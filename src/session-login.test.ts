import { describe, expect, it } from "vitest";
import indexHtml from "../index.html?raw";
import {
  bindSavedLoginSession, loginAnswerError, sessionLoginHint, sessionLoginInputLabel, sessionLoginSaveLabel,
  sessionLoginTitle, suggestedLoginName,
} from "./session-login";

describe("session login helpers", () => {
  it("validates the response like the backend", () => {
    expect(loginAnswerError("")).toBe("Enter a response or Cancel.");
    expect(loginAnswerError("a".repeat(1023))).toBeNull();
    expect(loginAnswerError("a".repeat(1024))).toBe("Use a response of at most 1,023 characters.");
    expect(loginAnswerError("line\nbreak")).toBe("The response cannot contain control characters.");
    expect(loginAnswerError("carriage\rreturn")).toBe("The response cannot contain control characters.");
    expect(loginAnswerError("null\u0000byte")).toBe("The response cannot contain control characters.");
    expect(loginAnswerError("escape\u001bcode")).toBe("The response cannot contain control characters.");
    expect(loginAnswerError("correct horse battery staple")).toBeNull();
  });

  it("builds the dialog title and input label", () => {
    expect(sessionLoginTitle("example.com")).toBe("Sign in to example.com");
    expect(sessionLoginInputLabel(true)).toBe("Password");
    expect(sessionLoginInputLabel(false)).toBe("Authentication response");
  });

  it("selects the hint for each save option combination", () => {
    expect(sessionLoginHint(true, true)).toBe(
      "OpenSSH asked for this response. It goes only to the SSH client. Remember keeps it in memory for this session; Save to Saved logins stores it in the system credential store.",
    );
    expect(sessionLoginHint(true, false)).toBe(
      "OpenSSH asked for this response. It goes only to the SSH client. Remember keeps it in memory for this session.",
    );
    expect(sessionLoginHint(false, false)).toBe(
      "OpenSSH asked for this response. It goes only to the SSH client and is not stored.",
    );
  });

  it("describes saving without mentioning an unavailable Remember option", () => {
    const hint = sessionLoginHint(false, true);
    expect(hint).toBe(
      "OpenSSH asked for this response. It goes only to the SSH client. Save to Saved logins stores it in the system credential store.",
    );
    expect(hint).not.toContain("Remember");
  });

  it("names the save action for saved devices and one-off connections", () => {
    expect(sessionLoginSaveLabel(false)).toBe("Save to Saved logins");
    expect(sessionLoginSaveLabel(true)).toBe("Save password for this session");
  });

  it("explains saved-device saving, binding, and reconnects accurately", () => {
    const hint = sessionLoginHint(false, true, true);
    expect(hint).toBe(
      "OpenSSH asked for this response. It goes only to the SSH client. Save password for this session stores it in the system credential store, updates this saved device's login, and binds the session so reconnects use it.",
    );
    expect(hint).not.toContain("Remember");
    expect(sessionLoginHint(true, true, true)).toBe(
      "OpenSSH asked for this response. It goes only to the SSH client. Remember keeps it in memory for this session; Save password for this session stores it in the system credential store, updates this saved device's login, and binds the session so reconnects use it.",
    );
  });

  it("binds a saved device's sessions to the stored login for reconnects", () => {
    const endpoint = { host: "example.com", credentialId: null };
    const session = { profileId: "device-1", usingVault: false, endpoint };
    expect(bindSavedLoginSession(session, "device-1", "cred-1")).toBe(true);
    expect(session.usingVault).toBe(true);
    expect(session.endpoint).toEqual({ host: "example.com", credentialId: "cred-1" });
    expect(endpoint.credentialId).toBeNull();
    // A session for another device, or one with no saved profile, is left alone.
    const other = { profileId: "device-2", usingVault: false, endpoint: null };
    expect(bindSavedLoginSession(other, "device-1", "cred-1")).toBe(false);
    expect(other.usingVault).toBe(false);
    expect(bindSavedLoginSession(other, null, "cred-1")).toBe(false);
    // Sessions already using the same credential stay bound without churn.
    expect(bindSavedLoginSession(session, "device-1", "cred-1")).toBe(false);
    // A saved-device session using an older or shared login is rebound too.
    const shared = {
      profileId: "device-1", usingVault: true,
      endpoint: { host: "example.com", credentialId: "shared-cred" },
    };
    expect(bindSavedLoginSession(shared, "device-1", "cred-1")).toBe(true);
    expect(shared.usingVault).toBe(true);
    expect(shared.endpoint).toEqual({ host: "example.com", credentialId: "cred-1" });
  });

  it("suggests a login name from the device name or the username and host", () => {
    expect(suggestedLoginName("Production", "root", "example.com")).toBe("Production");
    expect(suggestedLoginName("  Production  ", "root", "example.com")).toBe("Production");
    expect(suggestedLoginName(null, "root", "example.com")).toBe("root@example.com");
    expect(suggestedLoginName("   ", "root", "example.com")).toBe("root@example.com");
    expect(suggestedLoginName("Server\nName", "root", "example.com")).toBe("ServerName");
    expect(suggestedLoginName("bad\u0000\u0007name", "root", "example.com")).toBe("badname");
    expect(suggestedLoginName("a".repeat(100), "root", "example.com")).toBe("a".repeat(80));
    expect(suggestedLoginName("\u0000\u0001", "root", "example.com")).toBe("Saved login");
  });
});

describe("Session login dialog markup", () => {
  it("has unique element ids", () => {
    const ids = [...indexHtml.matchAll(/\bid=["']([^"']+)["']/g)].map((match) => match[1]);
    expect(ids.length).toBeGreaterThan(0);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("includes every control the sign-in dialog binds", () => {
    const required = [
      "session-login-dialog", "session-login-form", "session-login-title",
      "session-login-prompt", "session-login-input-label", "session-login-input",
      "session-login-remember-field", "session-login-remember",
      "session-login-save-field", "session-login-save", "session-login-save-label",
      "session-login-hint", "session-login-error", "session-login-cancel", "session-login-submit",
    ];
    for (const id of required) {
      expect(indexHtml, id).toContain(`id="${id}"`);
    }
  });

  it("marks up the session login dialog", () => {
    expect(indexHtml).toContain('id="session-login-dialog"');
    expect(indexHtml).toContain('class="session-login-dialog"');
    expect(indexHtml).toContain('aria-labelledby="session-login-title"');
    expect(indexHtml).toContain('<h2 id="session-login-title">');
    expect(indexHtml).toContain('<pre id="session-login-prompt"></pre>');
    const input = indexHtml.match(/<input[^>]*id="session-login-input"[^>]*>/)?.[0] ?? "";
    expect(input).toContain('type="password"');
    expect(input).toContain('maxlength="1023"');
    expect(input).toContain('autocomplete="off"');
    expect(input).toContain('spellcheck="false"');
    expect(indexHtml).toMatch(/id="session-login-error"[^>]*\bhidden\b/);
    expect(indexHtml).toMatch(/id="session-login-cancel"[^>]*>Cancel</);
    expect(indexHtml).toMatch(/id="session-login-submit"[^>]*>Sign in</);
    expect(indexHtml).toMatch(/id="session-login-remember-field"[^>]*\bhidden\b/);
    expect(indexHtml).toMatch(/id="session-login-save-field"[^>]*\bhidden\b/);
    expect(indexHtml).toContain('id="session-login-remember"> Remember for this session</label>');
    expect(indexHtml).toContain('id="session-login-save"> <span id="session-login-save-label">Save to Saved logins</span></label>');
  });
});
