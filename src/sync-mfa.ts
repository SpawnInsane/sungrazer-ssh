import { toString as qrToString } from "qrcode";

export function mfaOtpauthUri(secret: string): string {
  const key = secret.replace(/\s+/g, "").toUpperCase();
  if (!key) throw new Error("The authenticator key is empty.");
  return `otpauth://totp/${encodeURIComponent("Sungrazer Sync")}?secret=${encodeURIComponent(key)}&issuer=Sungrazer&algorithm=SHA1&digits=6&period=30`;
}

/** Render the enrollment URI to SVG locally; no network request or third-party image. */
export function renderMfaQrSvg(uri: string): Promise<string> {
  return qrToString(uri, { type: "svg", errorCorrectionLevel: "M", margin: 1 });
}
