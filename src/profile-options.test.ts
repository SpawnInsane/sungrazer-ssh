import { describe, expect, it } from "vitest";
import type { Profile } from "./desktop";
import { parseSettingsExport } from "./settings-export";
import { keys, buildDeviceBackup, parseDevices } from "./workspace";
import { createWorkspaceSync } from "./workspace-sync";

const policies = ["default", "post-quantum", "post-quantum-only"] as const;

function backup(options: Record<string, unknown>) {
  return JSON.stringify({
    version: 1,
    devices: [{ name: "Core", host: "core.example", username: "admin", port: 2222, options }],
  });
}

describe("profile option round trip", () => {
  it("keeps key exchange and host key policies through backup import", () => {
    const [device] = parseDevices(backup({
      identityFile: "/keys/id_ed25519",
      certificateFile: "",
      jumpHost: "",
      keyExchange: "post-quantum",
      hostKeyPolicy: "post-quantum-only",
      keepAlive: 30,
      socksPort: null,
      compression: true,
      forwardAgent: false,
      forwardX11: false,
      tcpForward: null,
    }), "devices.json").devices;
    expect(device.options?.keyExchange).toBe("post-quantum");
    expect(device.options?.hostKeyPolicy).toBe("post-quantum-only");
    expect(device.options?.identityFile).toBe("/keys/id_ed25519");
  });

  it("reads every supported host key policy and defaults missing values", () => {
    for (const hostKeyPolicy of policies) {
      const [device] = parseDevices(backup({ hostKeyPolicy }), "devices.json").devices;
      expect(device.options?.hostKeyPolicy).toBe(hostKeyPolicy);
    }
    const [legacy] = parseDevices(backup({ compression: true }), "devices.json").devices;
    expect(legacy.options?.keyExchange).toBe("default");
    expect(legacy.options?.hostKeyPolicy).toBe("default");
  });

  it("rejects unknown policy values instead of silently changing them", () => {
    expect(() => parseDevices(backup({ keyExchange: "quantum" }), "devices.json"))
      .toThrow(/key exchange policy/i);
    expect(() => parseDevices(backup({ hostKeyPolicy: "quantum" }), "devices.json"))
      .toThrow(/host key policy/i);
  });

  it("keeps policies and port forwards through a full backup round trip", () => {
    const profile: Profile = {
      id: "p1",
      name: "Core",
      group: "Lab",
      host: "core.example",
      username: "admin",
      port: 2222,
      options: {
        identityFile: "/keys/id_ed25519",
        certificateFile: "",
        jumpHost: "",
        keyExchange: "post-quantum-only",
        hostKeyPolicy: "post-quantum",
        keepAlive: 30,
        socksPort: null,
        compression: true,
        forwardAgent: false,
        forwardX11: false,
        tcpForward: null,
        forwards: [
          { direction: "local", listenPort: 8080, targetHost: "core.example", targetPort: 80 },
        ],
      },
    };

    const exported = buildDeviceBackup([profile]);
    const [device] = parseDevices(exported, "backup.json").devices;
    expect(device.options).toMatchObject({
      keyExchange: "post-quantum-only",
      hostKeyPolicy: "post-quantum",
      forwards: [{ direction: "local", listenPort: 8080, targetHost: "core.example", targetPort: 80 }],
    });

    const redacted = buildDeviceBackup([profile], true);
    const [safe] = parseDevices(redacted, "backup.json").devices;
    expect(safe.options).toMatchObject({
      keyExchange: "post-quantum-only",
      hostKeyPolicy: "post-quantum",
    });
    expect(safe.options?.identityFile).toBe("");
  });

  it("initializes imported XML sessions with default policies", () => {
    const xml = `<?xml version="1.0"?><Config version="3.0"><key name="Sessions">
      <key name="Core">
        <dword name="Is Session">1</dword>
        <string name="Protocol Name">SSH2</string>
        <string name="Hostname">core.example</string>
        <dword name="[SSH2] Port">22</dword>
        <string name="Identity Filename V2">/keys/id_ed25519</string>
      </key>
    </key></Config>`;
    const [device] = parseSettingsExport(xml).devices;
    expect(device.options).toMatchObject({
      identityFile: "/keys/id_ed25519",
      keyExchange: "default",
      hostKeyPolicy: "default",
    });
  });

  it("syncs connection defaults with host key and key exchange policies intact", async () => {
    const values = new Map<string, string>();
    const storage: Storage = {
      get length() { return values.size; },
      clear() { values.clear(); },
      getItem: (key) => values.get(key) ?? null,
      key: (index) => [...values.keys()][index] ?? null,
      removeItem: (key) => { values.delete(key); },
      setItem: (key, value) => { values.set(key, value); },
    };
    const defaults = JSON.stringify({
      username: "admin",
      options: { keyExchange: "post-quantum", hostKeyPolicy: "post-quantum-only" },
    });
    storage.setItem(keys.defaults, defaults);
    const sync = createWorkspaceSync({
      storage,
      isDesktop: () => true,
      invoke: (async (command: string, args?: Record<string, unknown>) => {
        if (command === "workspace_sync_bootstrap") {
          const local = (args as { local: Record<string, string> }).local;
          return { managed: Object.keys(local), values: local };
        }
        return undefined;
      }) as never,
    });
    await sync.hydrate();
    await sync.flush();
    expect(JSON.parse(storage.getItem(keys.defaults)!)).toMatchObject({
      options: { keyExchange: "post-quantum", hostKeyPolicy: "post-quantum-only" },
    });
  });
});
