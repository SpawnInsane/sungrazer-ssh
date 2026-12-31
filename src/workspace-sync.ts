/**
 * Workspace settings mirror for end-to-end encrypted sync.
 *
 * The webview owns its settings in localStorage; the Rust backend owns the
 * sync transport and needs a stable local copy of each synced value before it
 * can include it in a sync run. This module mirrors every syncable setting
 * asset into the backend, hydrates localStorage from that canonical copy on
 * startup, and applies remote settings after a sync completes.
 *
 * The terminal background image is deliberately local: it can be up to 1.5 MB
 * while the encrypted sync document is capped at 1 MiB. The rest of the
 * terminal preferences sync, and a local background image survives a remote
 * update.
 */

import { invoke } from "@tauri-apps/api/core";
import { isDesktop } from "./desktop";
import { keys } from "./workspace";

export interface SyncedWorkspaceSetting {
  /** Stable logical key used by the sync record and backend store. */
  key: string;
  /** localStorage key holding this asset. */
  storageKey: string;
}

export const syncedWorkspaceSettings: readonly SyncedWorkspaceSetting[] = [
  { key: "terminal", storageKey: keys.settings },
  { key: "snapshots", storageKey: keys.snapshots },
  { key: "notes", storageKey: keys.notes },
  { key: "connection-defaults", storageKey: keys.defaults },
  { key: "device-library", storageKey: keys.deviceLibrary },
  { key: "sidebar", storageKey: keys.sidebar },
  { key: "app-theme", storageKey: keys.appTheme },
  { key: "app-accent", storageKey: keys.appAccent },
  { key: "ui-appearance", storageKey: keys.ui },
  { key: "keywords", storageKey: keys.keywords },
  { key: "updates", storageKey: keys.updates },
  { key: "shortcuts", storageKey: keys.shortcuts },
  { key: "custom-schemes", storageKey: keys.customSchemes },
  { key: "commands", storageKey: keys.commands },
  { key: "command-dock", storageKey: keys.commandDock },
  { key: "button-bar", storageKey: keys.buttonBar },
  { key: "command-history", storageKey: keys.commandHistory },
];

export type SyncedWorkspaceKey = (typeof syncedWorkspaceSettings)[number]["key"];

export interface WorkspaceSyncSnapshot {
  managed: string[];
  values: Record<string, string>;
}

export interface WorkspaceSyncChange {
  key: string;
  value: string | null;
}

export interface WorkspaceSyncOptions {
  storage: Storage;
  isDesktop: () => boolean;
  invoke: <T>(command: string, args?: Record<string, unknown>) => Promise<T>;
}

export interface WorkspaceSyncController {
  /** Load the backend copy into localStorage before the UI reads settings. */
  hydrate(): Promise<SyncedWorkspaceKey[]>;
  /** Tell the sync bridge that a synced localStorage key was written. */
  noteChanged(): void;
  /** Push pending local changes to the backend store. */
  flush(): Promise<void>;
  /** Pull the canonical backend copy (including remote changes) into localStorage. */
  pull(): Promise<SyncedWorkspaceKey[]>;
}

const TERMINAL_KEY = "terminal";
const SNAPSHOTS_KEY = "snapshots";
const FLUSH_DELAY_MS = 120;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseObject(raw: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(raw);
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/** Terminal preferences sync without the potentially megabyte-sized image. */
function terminalSyncedValue(raw: string): string | null {
  const parsed = parseObject(raw);
  if (!parsed) return null;
  const { backgroundImage: _backgroundImage, ...rest } = parsed;
  return JSON.stringify(rest);
}

/** Keep this computer's background image when applying remote preferences. */
function mergeTerminalValue(remote: string, localRaw: string | null): string | null {
  const parsed = parseObject(remote);
  if (!parsed) return null;
  const local = localRaw === null ? null : parseObject(localRaw);
  if (local && typeof local.backgroundImage === "string" && local.backgroundImage) {
    parsed.backgroundImage = local.backgroundImage;
  } else {
    delete parsed.backgroundImage;
  }
  return JSON.stringify(parsed);
}

/**
 * Snapshots are session descriptors, not a login store. Credential ids stay
 * local to each computer so a synced snapshot cannot bind a local saved login
 * to a destination the user has not connected to here.
 */
function stripSnapshotCredentialIds(raw: string): string | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!Array.isArray(parsed)) return null;
  const cleaned = parsed.map((snapshot) => {
    if (!isRecord(snapshot) || !Array.isArray(snapshot.sessions)) return snapshot;
    return {
      ...snapshot,
      sessions: snapshot.sessions.map((session) => {
        if (!isRecord(session) || !isRecord(session.endpoint)) return session;
        const { credentialId: _credentialId, ...endpoint } = session.endpoint;
        return { ...session, endpoint };
      }),
    };
  });
  return JSON.stringify(cleaned);
}

/** Identity of a session for matching a synced descriptor to a local login. */
function sessionIdentity(session: unknown): string | null {
  if (!isRecord(session) || !isRecord(session.endpoint)) return null;
  const { name, endpoint } = session;
  if (typeof name !== "string") return null;
  if (typeof endpoint.host !== "string" || typeof endpoint.username !== "string") return null;
  return JSON.stringify([name, endpoint.host, endpoint.username]);
}

/** Preserve local credential bindings on snapshots that came from sync. */
function mergeSnapshotCredentialIds(remote: string, localRaw: string | null): string | null {
  let remoteParsed: unknown;
  let localParsed: unknown = null;
  try {
    remoteParsed = JSON.parse(remote);
    localParsed = localRaw === null ? null : JSON.parse(localRaw);
  } catch {
    return null;
  }
  if (!Array.isArray(remoteParsed)) return null;
  const localByName = new Map<string, Map<string, string>>();
  if (Array.isArray(localParsed)) {
    for (const snapshot of localParsed) {
      if (!isRecord(snapshot) || typeof snapshot.name !== "string" || !Array.isArray(snapshot.sessions)) continue;
      const credentials = new Map<string, string>();
      for (const session of snapshot.sessions) {
        const identity = sessionIdentity(session);
        if (!identity || !isRecord(session) || !isRecord(session.endpoint)) continue;
        if (typeof session.endpoint.credentialId === "string") {
          credentials.set(identity, session.endpoint.credentialId);
        }
      }
      localByName.set(snapshot.name, credentials);
    }
  }
  const merged = remoteParsed.map((snapshot) => {
    if (!isRecord(snapshot) || typeof snapshot.name !== "string" || !Array.isArray(snapshot.sessions)) {
      return snapshot;
    }
    const localCredentials = localByName.get(snapshot.name);
    return {
      ...snapshot,
      sessions: snapshot.sessions.map((session) => {
        if (!isRecord(session) || !isRecord(session.endpoint)) return session;
        const { credentialId: _remoteCredentialId, ...endpoint } = session.endpoint;
        const identity = sessionIdentity(session);
        const credentialId = identity ? localCredentials?.get(identity) : undefined;
        if (typeof credentialId !== "string") {
          return { ...session, endpoint };
        }
        return { ...session, endpoint: { ...endpoint, credentialId } };
      }),
    };
  });
  return JSON.stringify(merged);
}

function isJsonText(raw: string): boolean {
  try {
    JSON.parse(raw);
    return true;
  } catch {
    return false;
  }
}

interface CollectedValues {
  values: Record<string, string>;
  unreadable: Set<string>;
}

function collectSyncedValues(storage: Storage): CollectedValues {
  const values: Record<string, string> = {};
  const unreadable = new Set<string>();
  for (const definition of syncedWorkspaceSettings) {
    const raw = storage.getItem(definition.storageKey);
    if (raw === null) continue;
    if (definition.key === TERMINAL_KEY) {
      const normalized = terminalSyncedValue(raw);
      if (normalized === null) unreadable.add(definition.key);
      else values[definition.key] = normalized;
    } else if (definition.key === SNAPSHOTS_KEY) {
      const normalized = stripSnapshotCredentialIds(raw);
      if (normalized === null) unreadable.add(definition.key);
      else values[definition.key] = normalized;
    } else if (isJsonText(raw)) {
      values[definition.key] = raw;
    } else {
      unreadable.add(definition.key);
    }
  }
  return { values, unreadable };
}

function effectiveValue(key: string, raw: string | null): string | null {
  if (raw === null) return null;
  if (key === TERMINAL_KEY) return terminalSyncedValue(raw) ?? raw;
  if (key === SNAPSHOTS_KEY) return stripSnapshotCredentialIds(raw) ?? raw;
  return raw;
}

function applySnapshot(storage: Storage, snapshot: WorkspaceSyncSnapshot): SyncedWorkspaceKey[] {
  const managed = new Set(snapshot.managed.filter((key) => typeof key === "string"));
  const before = new Map<string, string | null>();
  for (const definition of syncedWorkspaceSettings) {
    before.set(definition.key, storage.getItem(definition.storageKey));
  }
  const changed: SyncedWorkspaceKey[] = [];
  for (const definition of syncedWorkspaceSettings) {
    if (!managed.has(definition.key)) continue;
    const value = Object.prototype.hasOwnProperty.call(snapshot.values, definition.key)
      ? snapshot.values[definition.key]
      : undefined;
    if (typeof value !== "string") {
      storage.removeItem(definition.storageKey);
    } else if (definition.key === TERMINAL_KEY) {
      const merged = mergeTerminalValue(value, before.get(definition.key) ?? null);
      if (merged === null) continue;
      storage.setItem(definition.storageKey, merged);
    } else if (definition.key === SNAPSHOTS_KEY) {
      const merged = mergeSnapshotCredentialIds(value, before.get(definition.key) ?? null);
      if (merged === null) continue;
      storage.setItem(definition.storageKey, merged);
    } else {
      storage.setItem(definition.storageKey, value);
    }
    const previous = before.get(definition.key) ?? null;
    if (effectiveValue(definition.key, previous) !== effectiveValue(definition.key, storage.getItem(definition.storageKey))) {
      changed.push(definition.key as SyncedWorkspaceKey);
    }
  }
  return changed;
}

/** Build a bridge around explicit storage/IPC so tests do not need Tauri. */
export function createWorkspaceSync(options: WorkspaceSyncOptions): WorkspaceSyncController {
  let lastKnown: Record<string, string> | null = null;
  let hydrated = false;
  let applying = false;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let queue: Promise<void> = Promise.resolve();

  const available = () => options.isDesktop();

  async function hydrate(): Promise<SyncedWorkspaceKey[]> {
    if (!available()) {
      lastKnown = collectSyncedValues(options.storage).values;
      hydrated = true;
      return [];
    }
    const local = collectSyncedValues(options.storage);
    try {
      const snapshot = await options.invoke<WorkspaceSyncSnapshot>("workspace_sync_bootstrap", {
        local: local.values,
      });
      applying = true;
      const changed = applySnapshot(options.storage, snapshot);
      applying = false;
      lastKnown = collectSyncedValues(options.storage).values;
      hydrated = true;
      return changed;
    } catch (error) {
      applying = false;
      console.warn("Could not load synced workspace settings:", error);
      lastKnown = local.values;
      hydrated = true;
      return [];
    }
  }

  function schedule(): void {
    if (!available() || !hydrated || applying) return;
    if (timer !== null) clearTimeout(timer);
    timer = setTimeout(() => {
      timer = null;
      void flush();
    }, FLUSH_DELAY_MS);
  }

  async function flush(): Promise<void> {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
    if (!available() || !hydrated) return queue;
    queue = queue
      .then(async () => {
        if (!available() || !hydrated) return;
        const current = collectSyncedValues(options.storage);
        const previous = lastKnown ?? {};
        const changes: WorkspaceSyncChange[] = [];
        for (const definition of syncedWorkspaceSettings) {
          if (current.unreadable.has(definition.key)) continue;
          const before = previous[definition.key];
          const next = current.values[definition.key];
          if (next === undefined && before === undefined) continue;
          if (next === before) continue;
          changes.push({ key: definition.key, value: next ?? null });
        }
        if (!changes.length) return;
        await options.invoke<void>("workspace_sync_update", { changes });
        const nextKnown: Record<string, string> = { ...current.values };
        for (const key of current.unreadable) {
          if (previous[key] !== undefined) nextKnown[key] = previous[key];
        }
        lastKnown = nextKnown;
      })
      .catch((error) => {
        console.warn("Could not save workspace settings for sync:", error);
      });
    return queue;
  }

  async function pull(): Promise<SyncedWorkspaceKey[]> {
    await flush();
    if (!available()) return [];
    try {
      const snapshot = await options.invoke<WorkspaceSyncSnapshot>("workspace_sync_snapshot");
      applying = true;
      const changed = applySnapshot(options.storage, snapshot);
      applying = false;
      lastKnown = collectSyncedValues(options.storage).values;
      return changed;
    } catch (error) {
      applying = false;
      console.warn("Could not apply synced workspace settings:", error);
      return [];
    }
  }

  return { hydrate, noteChanged: schedule, flush, pull };
}

const noopStorage: Storage = {
  length: 0,
  clear() {},
  getItem() { return null; },
  key() { return null; },
  removeItem() {},
  setItem() {},
};

let shared: WorkspaceSyncController | null = null;

function controller(): WorkspaceSyncController {
  if (!shared) {
    const storage = typeof window !== "undefined" ? window.localStorage : noopStorage;
    shared = createWorkspaceSync({ storage, isDesktop, invoke });
  }
  return shared;
}

/** Hydrate synced settings before the main UI reads localStorage. */
export function hydrateWorkspaceSettings(): Promise<SyncedWorkspaceKey[]> {
  return controller().hydrate();
}

/** Queue a mirror update after a syncable setting is persisted. */
export function noteWorkspaceSettingChanged(): void {
  controller().noteChanged();
}

/** Wait for queued localStorage changes to reach the backend. */
export function flushWorkspaceSettingChanges(): Promise<void> {
  return controller().flush();
}

/** Apply settings that arrived from another computer and return changed keys. */
export function applyRemoteWorkspaceSettings(): Promise<SyncedWorkspaceKey[]> {
  return controller().pull();
}
