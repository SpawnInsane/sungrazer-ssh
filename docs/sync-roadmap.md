# Sungrazer Sync roadmap

## 1.x — Optional federated sign-in

Deferred until after the 1.0 release. This is separate from the current MFA rollout.

Let subscribers link an external identity to an existing Sync account and sign in through the system browser without creating another subscription. Keep account-key sign-in available.

- Use authorization code flow with PKCE and validate the callback, issuer and state. Use a stable provider identifier and subject, never email alone, for account linking.
- Require fresh authentication for linking and unlinking. Prevent removal of the last usable sign-in method and notify the account owner of changes.
- Apply the same Sync MFA policy and revocable device authorization to every sign-in method. Test that an unlinked identity cannot access the account or silently create a duplicate subscription.
- Keep workspace decryption local. External identity providers must never receive encryption passphrases, recovery codes or workspace contents.
