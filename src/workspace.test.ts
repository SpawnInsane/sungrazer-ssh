import { describe, expect, it } from "vitest";
import { parseDevices, readTerminalPreferences } from "./workspace";

const backup = (device: Record<string, unknown>) => JSON.stringify({ version: 1, devices: [device] });

describe("device backups", () => {
  it("keeps protocol, logon actions and logging settings", () => {
    const [device] = parseDevices(backup({
      name: "Edge console",
      group: "Lab",
      host: "edge.example",
      protocol: "telnet",
      logon: {
        initialCommand: "show version",
        sendInitialCarriageReturn: true,
        expectSend: [{ expect: "Username:", send: "admin\r", timeoutMs: 5_000 }],
      },
      logging: {
        mode: "screen",
        filename: "%h-%Y%m%d.log",
        startOnConnect: true,
        timestamp: true,
        midnightRollover: true,
        uniqueName: false,
        append: false,
      },
    }), "devices.json").devices;
    expect(device.protocol).toBe("telnet");
    expect(device.logon?.expectSend[0]).toEqual({ expect: "Username:", send: "admin\r", timeoutMs: 5_000 });
    expect(device.logging?.mode).toBe("screen");
    expect(device.logging?.uniqueName).toBe(false);
  });

  it("leaves imported logon automation disabled until it is reviewed", () => {
    const [device] = parseDevices(backup({
      host: "edge.example",
      logon: {
        initialCommand: "reload",
        sendInitialCarriageReturn: false,
        expectSend: [{ expect: "Password:", send: "secret\r" }],
        enabled: true,
      },
    }), "devices.json").devices;
    expect(device.logon?.enabled).toBe(false);
    expect(device.logon?.initialCommand).toBe("reload");
  });

  it("defaults legacy backups to SSH", () => {
    const [device] = parseDevices(backup({ host: "core.example" }), "devices.json").devices;
    expect(device.protocol).toBe("ssh");
    expect(device.name).toBe("core.example");
  });

  it("accepts a protocol column in CSV imports and rejects unknown transports", () => {
    const [device] = parseDevices("host,protocol,port\nedge.example,telnet,2323\n", "devices.csv").devices;
    expect(device.protocol).toBe("telnet");
    expect(device.port).toBe(2323);
    expect(() => parseDevices("host,protocol\nedge.example,tn3270\n", "devices.csv")).toThrow(/protocol/i);
  });

  it("rejects oversized logon scripts", () => {
    const steps = Array.from({ length: 33 }, (_, index) => ({ expect: `p${index}`, send: "x" }));
    expect(() => parseDevices(backup({
      host: "core.example",
      logon: { initialCommand: "", sendInitialCarriageReturn: false, expectSend: steps },
    }), "devices.json")).toThrow(/32/);
  });

  it("reads credential bindings and encrypted logins from a version 2 backup", () => {
    const text = JSON.stringify({
      version: 2,
      devices: [
        { name: "Core", host: "core.example", credentialKey: "backup:login:1" },
        { name: "Edge", host: "edge.example" },
      ],
      credentials: {
        format: "sungrazer-credentials",
        version: 1,
        kdf: "bcrypt-pbkdf",
        rounds: 16,
        salt: "00112233445566778899aabbccddeeff",
        iv: "ffeeddccbbaa99887766554433221100",
        cipher: "aes-256-cbc",
        mac: "hmac-sha256",
        data: "00",
        tag: "00",
        exportId: "5c0d1d31-6a51-4a44-9d3f-6f4cf9a1e9a2",
        count: 1,
      },
    });
    const imported = parseDevices(text, "backup.json");
    expect(imported.devices.map(({ name }) => name)).toEqual(["Core", "Edge"]);
    expect(imported.logins).toEqual([]);
    expect(imported.bindings).toEqual(["backup:login:1", null]);
    expect(imported.backupCredentials?.count).toBe(1);
  });

  it("rejects backups from newer formats", () => {
    expect(() => parseDevices(JSON.stringify({ version: 4, devices: [] }), "backup.json"))
      .toThrow("Choose a Sungrazer SSH device backup with version 1, 2 or 3.");
  });

  it("reads the encrypted AI agent block from a version 3 backup", () => {
    const imported = parseDevices(JSON.stringify({
      version: 3,
      devices: [{ name: "Core", host: "core.example" }],
      agent: encryptedAgent(),
    }), "backup.json");
    expect(imported.devices.map(({ name }) => name)).toEqual(["Core"]);
    expect(imported.backupCredentials).toBeUndefined();
    expect(imported.backupAgent?.format).toBe("sungrazer-agent");
    expect(imported.backupAgent?.count).toBe(2);
  });

  it("reads both credentials and library agent blocks from a version 3 backup", () => {
    const imported = parseDevices(JSON.stringify({
      version: 3,
      devices: [{ name: "Core", host: "core.example", credentialKey: "backup:login:1" }],
      credentials: encryptedCredentials(),
      agent: encryptedAgent(),
    }), "backup.json");
    expect(imported.bindings).toEqual(["backup:login:1"]);
    expect(imported.backupCredentials?.count).toBe(1);
    expect(imported.backupAgent?.count).toBe(2);
  });

  it("keeps version 3 device-only and credentials-only backups working", () => {
    const devicesOnly = parseDevices(JSON.stringify({
      version: 3,
      devices: [{ name: "Core", host: "core.example" }],
    }), "backup.json");
    expect(devicesOnly.backupAgent).toBeUndefined();
    expect(devicesOnly.backupCredentials).toBeUndefined();

    const credentialsOnly = parseDevices(JSON.stringify({
      version: 3,
      devices: [{ name: "Core", host: "core.example" }],
      credentials: encryptedCredentials(),
    }), "backup.json");
    expect(credentialsOnly.backupCredentials?.count).toBe(1);
    expect(credentialsOnly.backupAgent).toBeUndefined();
  });

  it("rejects an unsupported or malformed AI agent block", () => {
    const backupWith = (agent: unknown) => JSON.stringify({
      version: 3,
      devices: [{ host: "core.example" }],
      agent,
    });
    expect(() => parseDevices(backupWith({ ...encryptedAgent(), format: "sungrazer-credentials" }), "backup.json"))
      .toThrow("This backup uses unsupported AI agent encryption.");
    expect(() => parseDevices(backupWith({ ...encryptedAgent(), version: 2 }), "backup.json"))
      .toThrow("This backup uses unsupported AI agent encryption.");
    expect(() => parseDevices(backupWith({ ...encryptedAgent(), data: "" }), "backup.json"))
      .toThrow("Invalid backup AI agent data.");
    expect(() => parseDevices(backupWith({ ...encryptedAgent(), count: 5001 }), "backup.json"))
      .toThrow("Invalid backup AI agent data.");
    expect(() => parseDevices(backupWith({ ...encryptedAgent(), rounds: 0 }), "backup.json"))
      .toThrow("Invalid backup AI agent data.");
    expect(() => parseDevices(backupWith("not an object"), "backup.json"))
      .toThrow("Invalid backup AI agent data.");
  });
});

function encryptedCredentials() {
  return {
    format: "sungrazer-credentials",
    version: 1,
    kdf: "bcrypt-pbkdf",
    rounds: 16,
    salt: "00112233445566778899aabbccddeeff",
    iv: "ffeeddccbbaa99887766554433221100",
    cipher: "aes-256-cbc",
    mac: "hmac-sha256",
    data: "00",
    tag: "00",
    exportId: "5c0d1d31-6a51-4a44-9d3f-6f4cf9a1e9a2",
    count: 1,
  };
}

function encryptedAgent() {
  return {
    format: "sungrazer-agent",
    version: 1,
    kdf: "bcrypt-pbkdf",
    rounds: 16,
    salt: "00112233445566778899aabbccddeeff",
    iv: "ffeeddccbbaa99887766554433221100",
    cipher: "aes-256-cbc",
    mac: "hmac-sha256",
    data: "11",
    tag: "22",
    exportId: "5c0d1d31-6a51-4a44-9d3f-6f4cf9a1e9a2",
    count: 2,
  };
}

describe("terminal preferences", () => {
  it("accepts the extended emulation list", () => {
    expect(readTerminalPreferences({ term: "vt220" }).term).toBe("vt220");
    expect(readTerminalPreferences({ term: "dumb" }).term).toBe("dumb");
  });

  it("still rejects emulations the terminal cannot render", () => {
    expect(() => readTerminalPreferences({ term: "tn3270" })).toThrow(/terminal type/i);
  });

  it("accepts bundled, system and custom scheme ids for a device theme", () => {
    expect(readTerminalPreferences({ theme: "solarized" }).theme).toBe("solarized");
    expect(readTerminalPreferences({ theme: "system" }).theme).toBe("system");
    expect(readTerminalPreferences({ theme: "custom-ocean-2" }).theme).toBe("custom-ocean-2");
    expect(readTerminalPreferences({ theme: "" }).theme).toBeNull();
    expect(() => readTerminalPreferences({ theme: "Not A Scheme" })).toThrow(/theme/i);
    expect(() => readTerminalPreferences({ theme: "__proto__" })).toThrow(/theme/i);
    expect(() => readTerminalPreferences({ theme: 42 })).toThrow(/theme/i);
  });

  it("reads the full per-device appearance profile", () => {
    const prefs = readTerminalPreferences({
      fontFamily: "JetBrains Mono",
      fontWeight: 500,
      fontWeightBold: 800,
      lineHeight: 1.4,
      letterSpacing: 0.5,
      padding: 8,
      cursorBlink: false,
      cursorWidth: 3,
      cursorInactive: "outline",
      minimumContrastRatio: 4.5,
    });
    expect(prefs).toMatchObject({
      fontFamily: "JetBrains Mono",
      fontWeight: 500,
      fontWeightBold: 800,
      lineHeight: 1.4,
      letterSpacing: 0.5,
      padding: 8,
      cursorBlink: false,
      cursorWidth: 3,
      cursorInactive: "outline",
      minimumContrastRatio: 4.5,
    });
    expect(readTerminalPreferences({ fontFamily: "", padding: "", cursorBlink: "", cursorInactive: "" }))
      .toMatchObject({ fontFamily: null, padding: null, cursorBlink: null, cursorInactive: null });
    expect(readTerminalPreferences({ cursorBlink: "true" }).cursorBlink).toBe(true);
    expect(readTerminalPreferences({ cursorBlink: "false" }).cursorBlink).toBe(false);
  });

  it("rejects out-of-range or malformed per-device appearance values", () => {
    expect(() => readTerminalPreferences({ fontWeight: 50 })).toThrow(/font weight/);
    expect(() => readTerminalPreferences({ fontWeightBold: 1000 })).toThrow(/bold weight/);
    expect(() => readTerminalPreferences({ lineHeight: 2.5 })).toThrow(/line height/);
    expect(() => readTerminalPreferences({ letterSpacing: 9 })).toThrow(/letter spacing/);
    expect(() => readTerminalPreferences({ padding: 40 })).toThrow(/padding/);
    expect(() => readTerminalPreferences({ cursorWidth: 0 })).toThrow(/cursor width/);
    expect(() => readTerminalPreferences({ cursorInactive: "blink" })).toThrow(/inactive cursor/);
    expect(() => readTerminalPreferences({ minimumContrastRatio: 9 })).toThrow(/contrast ratio/);
    expect(() => readTerminalPreferences({ cursorBlink: "sometimes" })).toThrow(/cursor blink/);
    expect(() => readTerminalPreferences({ fontFamily: "bad\nfamily" })).toThrow(/font family/);
  });
});
