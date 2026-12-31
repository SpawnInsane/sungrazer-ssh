import { describe, expect, it, vi } from "vitest";
import { keys } from "./workspace";
import {
  createWorkspaceSync,
  syncedWorkspaceSettings,
  type WorkspaceSyncChange,
  type WorkspaceSyncSnapshot,
} from "./workspace-sync";

class MemoryStorage implements Storage {
  private data = new Map<string, string>();
  get length() { return this.data.size; }
  clear() { this.data.clear(); }
  getItem(key: string) { return this.data.get(key) ?? null; }
  key(index: number) { return [...this.data.keys()][index] ?? null; }
  removeItem(key: string) { this.data.delete(key); }
  setItem(key: string, value: string) { this.data.set(key, value); }
}

function bridge(storage: MemoryStorage, handler: (command: string, args?: Record<string, unknown>) => unknown) {
  const invoke = vi.fn(async (command: string, args?: Record<string, unknown>) => handler(command, args));
  const sync = createWorkspaceSync({
    storage,
    isDesktop: () => true,
    invoke: invoke as <T>(command: string, args?: Record<string, unknown>) => Promise<T>,
  });
  return { sync, invoke };
}

describe("workspace settings sync bridge", () => {
  it("maps every synced asset to one unique localStorage key", () => {
    expect(syncedWorkspaceSettings).toHaveLength(17);
    expect(new Set(syncedWorkspaceSettings.map((entry) => entry.key)).size).toBe(17);
    expect(new Set(syncedWorkspaceSettings.map((entry) => entry.storageKey)).size).toBe(17);
    expect(syncedWorkspaceSettings.map((entry) => entry.key)).toEqual([
      "terminal", "snapshots", "notes", "connection-defaults", "device-library", "sidebar",
      "app-theme", "app-accent", "ui-appearance", "keywords", "updates", "shortcuts",
      "custom-schemes", "commands", "command-dock", "button-bar", "command-history",
    ]);
  });

  it("hydrates remote settings while preserving a local terminal background image", async () => {
    const storage = new MemoryStorage();
    storage.setItem(keys.settings, JSON.stringify({ theme: "dark", fontSize: 14, backgroundImage: "data:image/png;base64,AAAA" }));
    storage.setItem(keys.commands, JSON.stringify([{ id: "local", name: "Local", body: "show clock" }]));
    const updates: WorkspaceSyncChange[][] = [];
    const { sync } = bridge(storage, (command, args) => {
      if (command === "workspace_sync_bootstrap") {
        return {
          managed: ["terminal", "shortcuts", "notes", "commands"],
          values: {
            terminal: JSON.stringify({ theme: "light", fontSize: 16 }),
            shortcuts: JSON.stringify({ "app.settings": ["Ctrl+,"] }),
            // `notes` is managed without a value: an explicit deletion.
            commands: JSON.stringify([]),
          },
        };
      }
      if (command === "workspace_sync_update") {
        updates.push((args as { changes: WorkspaceSyncChange[] }).changes);
        return undefined;
      }
      throw new Error(`unexpected command ${command}`);
    });

    const changed = await sync.hydrate();
    expect(changed).toContain("terminal");
    expect(changed).toContain("commands");
    expect(changed).not.toContain("notes");
    expect(JSON.parse(storage.getItem(keys.settings)!)).toEqual({
      theme: "light",
      fontSize: 16,
      backgroundImage: "data:image/png;base64,AAAA",
    });
    expect(JSON.parse(storage.getItem(keys.shortcuts)!)).toEqual({ "app.settings": ["Ctrl+,"] });
    expect(storage.getItem(keys.notes)).toBeNull();
    expect(JSON.parse(storage.getItem(keys.commands)!)).toEqual([]);
    expect(updates).toEqual([]);
  });

  it("pushes changed and removed settings without sending the background image", async () => {
    const storage = new MemoryStorage();
    storage.setItem(keys.settings, JSON.stringify({ theme: "dark", backgroundImage: "data:image/png;base64,AAAA" }));
    storage.setItem(keys.notes, JSON.stringify("old"));
    const updates: WorkspaceSyncChange[][] = [];
    const { sync } = bridge(storage, (command, args) => {
      if (command === "workspace_sync_bootstrap") {
        const local = (args as { local: Record<string, string> }).local;
        return { managed: Object.keys(local), values: local } satisfies WorkspaceSyncSnapshot;
      }
      if (command === "workspace_sync_update") {
        updates.push((args as { changes: WorkspaceSyncChange[] }).changes);
        return undefined;
      }
      throw new Error(`unexpected command ${command}`);
    });
    await sync.hydrate();

    storage.setItem(keys.settings, JSON.stringify({
      theme: "light",
      fontSize: 16,
      backgroundImage: "data:image/png;base64,BBBB",
    }));
    storage.removeItem(keys.notes);
    storage.setItem(keys.keywords, JSON.stringify([{ id: "set", name: "Warnings", enabled: true, rules: [] }]));
    await sync.flush();

    expect(updates).toHaveLength(1);
    const terminal = updates[0].find((change) => change.key === "terminal");
    expect(terminal?.value).not.toContain("backgroundImage");
    expect(JSON.parse(terminal!.value!)).toEqual({ theme: "light", fontSize: 16 });
    expect(updates[0]).toContainEqual({ key: "notes", value: null });
    expect(updates[0].find((change) => change.key === "keywords")?.value).toContain("Warnings");
  });

  it("does not delete a remote terminal setting when local storage is unreadable", async () => {
    const storage = new MemoryStorage();
    storage.setItem(keys.settings, JSON.stringify({ theme: "dark" }));
    const updates: WorkspaceSyncChange[][] = [];
    const { sync } = bridge(storage, (command, args) => {
      if (command === "workspace_sync_bootstrap") {
        const local = (args as { local: Record<string, string> }).local;
        return { managed: Object.keys(local), values: local };
      }
      if (command === "workspace_sync_update") {
        updates.push((args as { changes: WorkspaceSyncChange[] }).changes);
        return undefined;
      }
      throw new Error(`unexpected command ${command}`);
    });
    await sync.hydrate();
    storage.setItem(keys.settings, "{not json");
    await sync.flush();
    expect(updates).toEqual([]);
  });

  it("applies pulled settings, removals, and returns the changed keys", async () => {
    const storage = new MemoryStorage();
    storage.setItem(keys.settings, JSON.stringify({ theme: "dark", backgroundImage: "data:image/png;base64,AAAA" }));
    storage.setItem(keys.notes, JSON.stringify("local note"));
    const snapshot: WorkspaceSyncSnapshot = {
      managed: ["terminal", "notes", "buttons"],
      values: {
        terminal: JSON.stringify({ theme: "light", fontSize: 15 }),
      },
    };
    const { sync } = bridge(storage, (command) => {
      if (command === "workspace_sync_bootstrap") {
        return {
          managed: ["terminal"],
          values: { terminal: JSON.stringify({ theme: "light", fontSize: 15 }) },
        };
      }
      if (command === "workspace_sync_snapshot") return snapshot;
      if (command === "workspace_sync_update") return undefined;
      throw new Error(`unexpected command ${command}`);
    });
    await sync.hydrate();
    const changed = await sync.pull();
    expect(JSON.parse(storage.getItem(keys.settings)!)).toEqual({
      theme: "light",
      fontSize: 15,
      backgroundImage: "data:image/png;base64,AAAA",
    });
    expect(storage.getItem(keys.notes)).toBeNull();
    expect(changed).toEqual(["notes"]);
  });

  it("does not bind a local credential when the synced session targets another host", async () => {
    const storage = new MemoryStorage();
    const localSnapshots = [{
      name: "Core",
      layout: "tabs",
      sessions: [{
        name: "core-sw-01",
        kind: "ssh",
        endpoint: { host: "10.0.0.1", username: "admin", port: 22, credentialId: "local-login" },
      }],
    }];
    storage.setItem(keys.snapshots, JSON.stringify(localSnapshots));
    const remoteSnapshots = [{
      name: "Core",
      layout: "tabs",
      sessions: [{
        name: "core-sw-01",
        kind: "ssh",
        endpoint: { host: "10.0.0.99", username: "admin", port: 22, credentialId: "remote-login" },
      }, {
        name: "core-sw-01",
        kind: "ssh",
        endpoint: { host: "10.0.0.1", username: "operator", port: 22, credentialId: "remote-login" },
      }],
    }];
    const { sync } = bridge(storage, (command, args) => {
      if (command === "workspace_sync_bootstrap") {
        const local = (args as { local: Record<string, string> }).local;
        return { managed: Object.keys(local), values: local };
      }
      if (command === "workspace_sync_update") return undefined;
      if (command === "workspace_sync_snapshot") {
        return {
          managed: ["snapshots"],
          values: { snapshots: JSON.stringify(remoteSnapshots) },
        } satisfies WorkspaceSyncSnapshot;
      }
      throw new Error(`unexpected command ${command}`);
    });
    await sync.hydrate();
    await sync.pull();

    const applied = JSON.parse(storage.getItem(keys.snapshots)!);
    expect(applied[0].sessions[0].endpoint.credentialId).toBeUndefined();
    expect(applied[0].sessions[1].endpoint.credentialId).toBeUndefined();
  });

  it("keeps snapshot credential ids local while syncing the rest of the snapshot", async () => {
    const storage = new MemoryStorage();
    const localSnapshots = [{
      name: "Core",
      layout: "tabs",
      sessions: [{
        name: "core-sw-01",
        kind: "ssh",
        endpoint: { host: "10.0.0.1", username: "admin", port: 22, credentialId: "local-login" },
      }],
    }];
    storage.setItem(keys.snapshots, JSON.stringify(localSnapshots));
    const updates: WorkspaceSyncChange[][] = [];
    const remoteSnapshots = [{
      name: "Core",
      layout: "tabs",
      sessions: [{
        name: "core-sw-01",
        kind: "ssh",
        endpoint: { host: "10.0.0.1", username: "admin", port: 2222, credentialId: "remote-login" },
      }],
    }];
    const { sync } = bridge(storage, (command, args) => {
      if (command === "workspace_sync_bootstrap") {
        const local = (args as { local: Record<string, string> }).local;
        return { managed: Object.keys(local), values: local };
      }
      if (command === "workspace_sync_update") {
        updates.push((args as { changes: WorkspaceSyncChange[] }).changes);
        return undefined;
      }
      if (command === "workspace_sync_snapshot") {
        return {
          managed: ["snapshots"],
          values: { snapshots: JSON.stringify(remoteSnapshots) },
        } satisfies WorkspaceSyncSnapshot;
      }
      throw new Error(`unexpected command ${command}`);
    });
    await sync.hydrate();
    const pulled = await sync.pull();
    expect(pulled).toEqual(["snapshots"]);
    const applied = JSON.parse(storage.getItem(keys.snapshots)!);
    expect(applied[0].sessions[0].endpoint.credentialId).toBe("local-login");
    expect(applied[0].sessions[0].endpoint.port).toBe(2222);

    storage.setItem(keys.snapshots, JSON.stringify([{
      ...localSnapshots[0],
      sessions: [{ ...localSnapshots[0].sessions[0], name: "core-sw-02" }],
    }]));
    await sync.flush();
    expect(updates).toHaveLength(1);
    const synced = JSON.parse(updates[0][0].value!);
    expect(synced[0].sessions[0].name).toBe("core-sw-02");
    expect(synced[0].sessions[0].endpoint.credentialId).toBeUndefined();
  });
});
