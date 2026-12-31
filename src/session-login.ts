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

export function sessionLoginHint(rememberable: boolean, savable: boolean): string {
  if (savable) {
    return "OpenSSH asked for this response. It goes only to the SSH client. Remember keeps it in memory for this session; Save to Saved logins stores it in the system credential store.";
  }
  if (rememberable) {
    return "OpenSSH asked for this response. It goes only to the SSH client. Remember keeps it in memory for this session.";
  }
  return "OpenSSH asked for this response. It goes only to the SSH client and is not stored.";
}

export function suggestedLoginName(profileName: string | null, username: string, host: string): string {
  const trimmedProfile = profileName?.trim() ?? "";
  const raw = trimmedProfile || `${username}@${host}`;
  const cleaned = raw.replace(/[\u0000-\u001F\u007F-\u009F]/g, "").trim();
  const capped = [...cleaned].slice(0, MAX_LOGIN_NAME_LENGTH).join("").trim();
  return capped || "Saved login";
}
