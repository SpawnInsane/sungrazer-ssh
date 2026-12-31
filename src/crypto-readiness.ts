import registry from "../crypto-registry.json";

/**
 * Cryptography families shared with the Rust agent through
 * `crypto-registry.json`. The registry is an exact-name lookup: unknown
 * algorithms must not be guessed from substrings.
 */
export type CryptoFamily = "ML-KEM" | "SNTRUP" | "ML-DSA" | "classical" | "legacy";
export type LookupFamily = CryptoFamily | "unknown";

export type ComponentStatus = "post-quantum" | "classical" | "legacy" | "unverified";

export interface CryptoAdvisory {
  kind: "nist-deprecation" | "migration";
  text: string;
}

export interface ComponentReadiness {
  name: string;
  family: LookupFamily;
  status: ComponentStatus;
  /** The algorithm is explicitly legacy (SHA-1, DSS, CBC, 3DES and similar). */
  legacy: boolean;
  advisory: CryptoAdvisory | null;
}

export interface UserAuthenticationReadiness {
  status: "unverified";
  label: string;
  detail: string;
}

export interface CryptoReadiness {
  keyExchange: ComponentReadiness;
  serverAuthentication: ComponentReadiness;
  userAuthentication: UserAuthenticationReadiness;
  /** At least one transport algorithm is explicitly legacy. */
  legacy: boolean;
  /** At least one transport algorithm is not in the shared registry. */
  unverified: boolean;
}

const FAMILIES: readonly CryptoFamily[] = ["ML-KEM", "SNTRUP", "ML-DSA", "classical", "legacy"];
const ALGORITHMS = registry as Record<string, string>;

const MIGRATION_ADVISORY: CryptoAdvisory = {
  kind: "migration",
  text:
    "Classical algorithm: no post-quantum protection. Plan a migration to a post-quantum or hybrid algorithm where the destination supports one. This is migration guidance, not a claim that this algorithm is legally prohibited.",
};

/**
 * Standalone Ed25519 and P-256 are kept in the classical family in the shared
 * registry. NIST's post-quantum transition guidance separately designates
 * these exact standalone uses as deprecated; hybrids, P-384 and P-521 are not
 * included here.
 */
const NIST_DEPRECATIONS: Record<string, string> = {
  "ssh-ed25519":
    "NIST deprecation advisory: standalone Ed25519 host signatures are designated deprecated in NIST post-quantum transition guidance. Prefer a post-quantum or hybrid host key where the destination supports one.",
  "ssh-ed25519-cert-v01@openssh.com":
    "NIST deprecation advisory: standalone Ed25519 certificate host signatures are designated deprecated in NIST post-quantum transition guidance. Prefer a post-quantum or hybrid host key where the destination supports one.",
  "sk-ssh-ed25519@openssh.com":
    "NIST deprecation advisory: standalone Ed25519 security-key host signatures are designated deprecated in NIST post-quantum transition guidance. Prefer a post-quantum or hybrid host key where the destination supports one.",
  "sk-ssh-ed25519-cert-v01@openssh.com":
    "NIST deprecation advisory: standalone Ed25519 security-key certificate host signatures are designated deprecated in NIST post-quantum transition guidance. Prefer a post-quantum or hybrid host key where the destination supports one.",
  "ecdsa-sha2-nistp256":
    "NIST deprecation advisory: standalone ECDSA P-256 host signatures are designated deprecated in NIST post-quantum transition guidance. Prefer a post-quantum or hybrid host key where the destination supports one.",
  "ecdsa-sha2-nistp256-cert-v01@openssh.com":
    "NIST deprecation advisory: standalone ECDSA P-256 certificate host signatures are designated deprecated in NIST post-quantum transition guidance. Prefer a post-quantum or hybrid host key where the destination supports one.",
  "sk-ecdsa-sha2-nistp256@openssh.com":
    "NIST deprecation advisory: standalone ECDSA P-256 security-key host signatures are designated deprecated in NIST post-quantum transition guidance. Prefer a post-quantum or hybrid host key where the destination supports one.",
  "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com":
    "NIST deprecation advisory: standalone ECDSA P-256 security-key certificate host signatures are designated deprecated in NIST post-quantum transition guidance. Prefer a post-quantum or hybrid host key where the destination supports one.",
  "ecdh-sha2-nistp256":
    "NIST deprecation advisory: standalone ECDH P-256 key exchange is designated deprecated in NIST post-quantum transition guidance. Prefer a post-quantum or hybrid key exchange where the destination supports one.",
};

/** Exact-name lookup in the shared registry. Unknown names stay unknown. */
export function familyOf(name: string): LookupFamily {
  const value = ALGORITHMS[name];
  return FAMILIES.includes(value as CryptoFamily) ? (value as CryptoFamily) : "unknown";
}

/** Exact-name check for the separate NIST deprecation advisory. */
export function advisoryFor(name: string): CryptoAdvisory | null {
  const text = NIST_DEPRECATIONS[name];
  return text ? { kind: "nist-deprecation", text } : null;
}

function component(name: string): ComponentReadiness {
  const family = familyOf(name);
  if (family === "unknown") {
    return {
      name,
      family,
      status: "unverified",
      legacy: false,
      advisory: null,
    };
  }
  if (family === "legacy") {
    return {
      name,
      family,
      status: "legacy",
      legacy: true,
      advisory: null,
    };
  }
  if (family === "classical") {
    return {
      name,
      family,
      status: "classical",
      legacy: false,
      advisory: advisoryFor(name) ?? MIGRATION_ADVISORY,
    };
  }
  return {
    name,
    family,
    status: "post-quantum",
    legacy: false,
    advisory: null,
  };
}

/**
 * Describe the transport algorithms separately from user authentication.
 * Key exchange and server authentication are read from the negotiated
 * algorithms; user authentication is not observable from the transport log
 * and is always reported as unverified.
 */
export function assessCrypto(kex: string, hostKey: string): CryptoReadiness {
  const keyExchange = component(kex);
  const serverAuthentication = component(hostKey);
  return {
    keyExchange,
    serverAuthentication,
    userAuthentication: {
      status: "unverified",
      label: "User authentication",
      detail:
        "User authentication: Not verified by this view. Transport details do not show how you authenticated to the server (password, public key, certificate or agent).",
    },
    legacy: keyExchange.legacy || serverAuthentication.legacy,
    unverified: keyExchange.status === "unverified" || serverAuthentication.status === "unverified",
  };
}
