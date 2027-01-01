import type { SessionCipher, SessionKind, SshCapabilities } from "./desktop";
import { assessCrypto, type ComponentReadiness, type CryptoReadiness } from "./crypto-readiness";

export interface CipherDisplay {
  /** Short name for the status bar chip. */
  label: string;
  /** Tooltip with every algorithm the connection negotiated. */
  detail: string;
  /** `none` means the transport is not encrypted at all. */
  state: "secure" | "weak" | "unverified" | "none";
  /** The key exchange is a post-quantum hybrid. */
  postQuantum: boolean;
  /** Separate transport findings; user authentication is always unverified. */
  readiness?: CryptoReadiness;
}

const TOKEN_LABELS: Record<string, string> = {
  aes128: "AES-128",
  aes192: "AES-192",
  aes256: "AES-256",
  "3des": "3DES",
  des: "DES",
  chacha20: "ChaCha20",
  poly1305: "Poly1305",
  ctr: "CTR",
  cbc: "CBC",
  gcm: "GCM",
  hmac: "HMAC",
  umac: "UMAC",
  sha1: "SHA1",
  sha2: "SHA2",
  md5: "MD5",
  etm: "ETM",
  enc: "ENC",
  none: "None",
  implicit: "AEAD",
  mlkem768: "ML-KEM-768",
  "mlkem768x25519": "ML-KEM-768/X25519",
  "mlkem768nistp256": "ML-KEM-768/P-256",
  sntrup761: "sntrup761",
  curve25519: "Curve25519",
  x25519: "X25519",
  sha256: "SHA2-256",
  sha512: "SHA2-512",
  mldsa44: "ML-DSA-44",
  mldsa65: "ML-DSA-65",
  mldsa87: "ML-DSA-87",
};

const EXTENSION_SUFFIX = "@openssh.com";

/**
 * OpenSSH reports algorithm names in their wire form, such as
 * `[EMAIL]` or `aes256-ctr`. Drop the extension suffix and
 * case the parts the way vendor documentation writes them.
 */

export function cipherName(value: string): string {
  const trimmed = value.trim();
  const name = trimmed.endsWith(EXTENSION_SUFFIX)
    ? trimmed.slice(0, -EXTENSION_SUFFIX.length)
    : trimmed;
  if (!name) return "Unknown";
  if (name === "<implicit>") return "AEAD";
  return name
    .split("-")
    .map((token) => TOKEN_LABELS[token.toLowerCase()] ?? token.toUpperCase())
    .join("-");
}

/** The MAC digest, or an empty string when the cipher authenticates itself. */
function macDigest(cipher: SessionCipher): string {
  const client = cipher.clientMac.trim();
  const server = cipher.serverMac.trim();
  const mac = client === server ? client : `${client} / ${server}`;
  if (!mac || mac === "<implicit>") return "";
  // hmac-sha2-256-etm becomes SHA2-256-ETM; the HMAC wrapper adds nothing.
  return cipherName(mac).replace(/^HMAC-/, "");
}

/** SHA named inside a key-exchange algorithm, such as curve25519-sha256. */
function hashFromKeyExchange(kex: string): string {
  const wire = kex.toLowerCase();
  // ECDH names carry the curve, not the hash: RFC 5656 pairs them.
  if (wire.includes("nistp521")) return "SHA2-512";
  if (wire.includes("nistp384")) return "SHA2-384";
  if (wire.includes("nistp256")) return "SHA2-256";
  if (wire.includes("sha512")) return "SHA2-512";
  if (wire.includes("sha384")) return "SHA2-384";
  if (wire.includes("sha256")) return "SHA2-256";
  if (wire.includes("sha1")) return "SHA1";
  return "";
}

/**
 * The SHA protecting the session: the per-packet MAC digest when the connection
 * negotiates one, otherwise the hash of the key exchange, because an AEAD
 * cipher authenticates its packets itself and has no separate MAC.
 */
function hashAlgorithm(cipher: SessionCipher): string {
  return macDigest(cipher) || hashFromKeyExchange(cipher.kex) || "AEAD";
}

/** What actually authenticates the packets, for the tooltip. */
function authentication(cipher: SessionCipher): string {
  const mac = macDigest(cipher);
  if (mac) return mac;
  const wire = cipher.clientToServer.toLowerCase();
  if (wire.includes("poly1305")) return "Poly1305 inside the cipher";
  if (wire.includes("gcm")) return "GHASH inside the cipher";
  return "AEAD";
}

function componentStatus(cipher: SessionCipher, component: ComponentReadiness): string {
  switch (component.status) {
    case "post-quantum":
      return cipher.postQuantumHostKey && component.name === cipher.hostKey
        ? "post-quantum"
        : component.family === "ML-DSA"
          ? "post-quantum"
          : "post-quantum hybrid";
    case "classical":
      return "classical";
    case "legacy":
      return "legacy, weak";
    default:
      return "unverified";
  }
}

function sshDetail(cipher: SessionCipher): string {
  const forward = cipherName(cipher.clientToServer);
  const reverse = cipherName(cipher.serverToClient);
  const lines = [
    forward === reverse
      ? `Encryption: ${forward}`
      : `Encryption: ${forward} client to server, ${reverse} server to client`,
    `Authentication: ${authentication(cipher)}`,
  ];
  const readiness = assessCrypto(cipher.kex, cipher.hostKey);
  if (cipher.kex) {
    lines.push(
      `Key exchange: ${cipherName(cipher.kex)} (${componentStatus(cipher, readiness.keyExchange)})`,
    );
    if (readiness.keyExchange.advisory) {
      lines.push(`Advisory: ${readiness.keyExchange.advisory.text}`);
    }
  }
  if (cipher.hostKey) {
    lines.push(
      `Server authentication: ${cipherName(cipher.hostKey)} (${componentStatus(cipher, readiness.serverAuthentication)})`,
    );
    if (readiness.serverAuthentication.advisory) {
      lines.push(`Advisory: ${readiness.serverAuthentication.advisory.text}`);
    }
  }
  lines.push(
    "User authentication: Unverified — this view does not inspect how you logged in to the server.",
  );
  return lines.join("\n");
}

export interface KeyExchangeHint {
  /** Short label for the SSH options panel. */
  text: string;
  /** Whether the client can negotiate a post-quantum key exchange at all. */
  offered: boolean;
}

/**
 * Explain what the installed OpenSSH client offers for key exchange, and
 * whether the post-quantum choices can be enabled.
 */
export function describeKeyExchange(capabilities: SshCapabilities | null): KeyExchangeHint {
  if (!capabilities) {
    return {
      text: "This editor hint is not definitive: the browser build cannot inspect the local OpenSSH client. In the desktop app, key exchange is negotiated per destination; use the Key exchange option above to override the preference for this destination.",
      offered: false,
    };
  }
  const offered = capabilities.postQuantumKex.length > 0;
  const client = capabilities.version ? `OpenSSH ${capabilities.version}` : "This OpenSSH client";
  return {
    offered,
    text: offered
      ? `${client} supports ${capabilities.postQuantumKex.join(", ")}. This editor hint reflects only the local client, not the destination server: what negotiates depends on the host you connect to. Use the Key exchange option above to override the preference for this destination.`
      : `${client} offers no post-quantum key exchange. Install OpenSSH 9.9 or newer to negotiate ML-KEM-768 with devices that support it. This editor hint reflects only the local client, not the destination server; the Key exchange option above remains available as a per-destination override, but this client cannot negotiate post-quantum methods.`,
  };
}

/**
 * Describe how the active session is protected. SSH and SFTP report what
 * OpenSSH actually negotiated; the plain-text transports say so plainly;
 * a local shell has no network transport to describe, so it reports nothing.
 */
export function describeCipher(kind: SessionKind, cipher: SessionCipher | null): CipherDisplay | null {
  if (kind === "ssh" || kind === "sftp") {
    if (!cipher) return null;
    const hash = hashAlgorithm(cipher);
    const readiness = assessCrypto(cipher.kex, cipher.hostKey);
    return {
      label: hash,
      detail: sshDetail(cipher),
      state: cipher.weak || readiness.legacy
        ? "weak"
        : readiness.unverified
          ? "unverified"
          : "secure",
      postQuantum: cipher.postQuantum,
      readiness,
    };
  }
  if (kind === "telnet") {
    return {
      label: "Unencrypted",
      detail: "Telnet sends everything you type and everything the device prints in clear text. Use SSH when the device supports it.",
      postQuantum: false,
      state: "none",
    };
  }
  if (kind === "raw") {
    return {
      label: "Unencrypted",
      detail: "A raw TCP session has no encryption. Use SSH when the device supports it.",
      postQuantum: false,
      state: "none",
    };
  }
  if (kind === "serial") {
    return {
      label: "Unencrypted",
      detail: "A serial console connection has no encryption.",
      postQuantum: false,
      state: "none",
    };
  }
  return null;
}
