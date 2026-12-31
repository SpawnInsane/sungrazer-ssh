import type { KeyExchangePolicy, SshOptions, TcpForward } from "./desktop";

export const keyExchangePolicies: readonly KeyExchangePolicy[] = [
  "default",
  "post-quantum",
  "post-quantum-only",
];

/** Read a key-exchange or host-key policy, defaulting absent values. */
export function readPolicy(value: unknown, label: string): KeyExchangePolicy {
  if (value == null || value === "") return "default";
  const found = keyExchangePolicies.find((policy) => policy === value);
  if (!found) throw new Error(`Invalid SSH ${label} policy.`);
  return found;
}

function readForwards(value: unknown): TcpForward[] {
  if (value == null) return [];
  if (!Array.isArray(value)) throw new Error("Invalid SSH port forwards.");
  return value.map((entry) => {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      throw new Error("Invalid SSH port forward.");
    }
    const forward = entry as Partial<TcpForward>;
    if (forward.direction !== "local" && forward.direction !== "remote") {
      throw new Error("Invalid SSH port forward direction.");
    }
    for (const key of ["listenPort", "targetPort"] as const) {
      const port = forward[key];
      if (typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535) {
        throw new Error("Invalid SSH port forward port.");
      }
    }
    if (typeof forward.targetHost !== "string") {
      throw new Error("Invalid SSH port forward target host.");
    }
    return {
      direction: forward.direction,
      listenPort: forward.listenPort!,
      targetHost: forward.targetHost,
      targetPort: forward.targetPort!,
    };
  });
}

/** Normalize the SSH options an imported backup carries. */
export function readBackupOptions(options: Partial<SshOptions>): SshOptions {
  return {
    identityFile: options.identityFile ?? "",
    certificateFile: options.certificateFile ?? "",
    jumpHost: options.jumpHost ?? "",
    keyExchange: readPolicy(options.keyExchange, "key exchange"),
    hostKeyPolicy: readPolicy(options.hostKeyPolicy, "host key"),
    keepAlive: options.keepAlive ?? null,
    socksPort: options.socksPort ?? null,
    compression: options.compression ?? false,
    forwardAgent: options.forwardAgent ?? false,
    forwardX11: options.forwardX11 ?? false,
    tcpForward: options.tcpForward ?? null,
    forwards: readForwards(options.forwards),
  };
}
