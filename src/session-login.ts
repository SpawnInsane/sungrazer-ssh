/** Pure helpers for the terminal session sign-in dialog. */

const MAX_ANSWER_LENGTH = 1023;
const MAX_LOGIN_NAME_LENGTH = 80;

/** Mirrors the backend's answer validation, returning an error message or null. */
export function loginAnswerError(value: string): string | null {
  if (!value.length) return "Enter a response or Cancel.";
  if (value.length > MAX_ANSWER_LENGTH) return "Use a response of at most 1,023 characters.";
  if (/[\u0000-\u001F\u007F-\u009F]/.test(value)) return "The response cannot contain control characters.";
  return null;
}

export function sessionLoginTitle(host: string): string {
  return `Sign in to ${host}`;
}

export function sessionLoginInputLabel(secret: boolean): string {
  return secret ? "Password" : "Authentication response";
}

export function sessionLoginHint(rememberable: boolean, savable: boolean, savedProfile = false): string {
  const base = "OpenSSH asked for this response. It goes only to the SSH client.";
  const remember = "Remember keeps it in memory for this session";
  const save = savedProfile
    ? "Save password for this session stores it in the system credential store, updates this saved device's login, and binds the session so reconnects use it"
    : "Save to Saved logins stores it in the system credential store";
  if (savable && rememberable) return `${base} ${remember}; ${save}.`;
  if (savable) return `${base} ${save}.`;
  if (rememberable) return `${base} ${remember}.`;
  return "OpenSSH asked for this response. It goes only to the SSH client and is not stored.";
}

export function sessionLoginSaveLabel(savedProfile: boolean): string {
  return savedProfile ? "Save password for this session" : "Save to Saved logins";
}

/** A session's saved-device link and the endpoint it reconnects with. */
export interface SavedLoginSession {
  profileId: string | null;
  usingVault: boolean;
  endpoint: { credentialId?: string | null } | null;
}

/**
 * Point a saved device's session at a stored login so reconnects reuse it.
 * Returns true when the session changed.
 */
export function bindSavedLoginSession(
  session: SavedLoginSession,
  profileId: string | null,
  credentialId: string,
): boolean {
  if (!profileId || session.profileId !== profileId) return false;
  if (session.usingVault && session.endpoint?.credentialId === credentialId) return false;
  session.usingVault = true;
  if (session.endpoint) session.endpoint = { ...session.endpoint, credentialId };
  return true;
}

export function suggestedLoginName(profileName: string | null, username: string, host: string): string {
  const trimmedProfile = profileName?.trim() ?? "";
  const raw = trimmedProfile || `${username}@${host}`;
  const cleaned = raw.replace(/[\u0000-\u001F\u007F-\u009F]/g, "").trim();
  const capped = [...cleaned].slice(0, MAX_LOGIN_NAME_LENGTH).join("").trim();
  return capped || "Saved login";
}
