# Update manifest v2 bridge helper

`update-manifest-bridge.cjs` is a standalone, dependency-free Node CLI that
produces and verifies the `latest-v2.json` bridge manifest next to the existing
Tauri `latest.json`. It only reads `latest.json`; the legacy file and the
installer bytes are never rewritten. It is a bridge helper only: no release
workflow, production key, or production secret is changed by these files.

Requires Node 24.8+ or Node 26 with `node:crypto` ML-DSA-65 support. Run it with
either installed Node or through `npm exec`, for example:

```sh
npm exec --yes --package=node@24.8.0 -- node .github/scripts/update-manifest-bridge.cjs --help
npm exec --yes --package=node@26 -- node .github/scripts/update-manifest-bridge.cjs --help
```

## Manifest contract

`latest-v2.json` has this shape, with exactly the same platform keys as the
legacy `latest.json`:

```json
{
  "platforms": {
    "linux-x86_64": {
      "url": "https://github.com/SpawnInsane/sungrazer-ssh/releases/download/v1.2.3/Sungrazer.SSH_1.2.3_amd64.AppImage",
      "version": "1.2.3",
      "sha256": "<64 lowercase hex characters>",
      "signature": "<standard padded base64 ML-DSA-65 signature>"
    }
  }
}
```

`version` never has a leading `v`. `sha256` is computed from the local artifact
file named by the URL's basename in the artifacts directory. `signature` is
standard base64 of the 3309-byte pure ML-DSA-65 signature, using the empty
context, over the exact UTF-8 bytes below (including the final LF):

```text
sungrazer-ssh-update-v2
{version}
{platform}
{url}
{sha256}
```

The signature is over those statement bytes, not over a JSON serialization of
the manifest.

## Signing and verification

Environment variables:

- `SUNGRAZER_UPDATE_MLDSA65_PRIVATE_KEY` — base64 PKCS8 DER ML-DSA-65 private key.
- `SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY` — raw 1952-byte ML-DSA-65 public key,
  standard padded base64 (not SPKI/PEM).

```sh
# Produce latest-v2.json; latest.json is read-only input.
SUNGRAZER_UPDATE_MLDSA65_PRIVATE_KEY="$(cat /path/to/private-key.pk8.b64)" \
  node .github/scripts/update-manifest-bridge.cjs sign \
  latest.json installers latest-v2.json

# Verify local artifact bytes, digests, statements, and signatures.
# Passing latest.json additionally enforces the same platform keys, version,
# and URLs as the legacy manifest.
SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY="$(cat /path/to/public-key.raw.b64)" \
  node .github/scripts/update-manifest-bridge.cjs verify \
  latest-v2.json installers latest.json

# Print the exact statement bytes for a single entry.
node .github/scripts/update-manifest-bridge.cjs statement \
  1.2.3 linux-x86_64 "https://example.invalid/Sungrazer.SSH_1.2.3_amd64.AppImage" \
  "<64 lowercase hex characters>"
```

Verification recomputes the SHA-256 from the local artifact, rejects malformed
or non-canonical base64, rejects a leading-`v` version, checks the 3309-byte
signature length, and verifies ML-DSA-65 with an empty context. If the public
key is also present during signing, the signer verifies each produced signature
before writing the manifest.

## Ephemeral fixture for cross-language testing

`fixture` is a test-only command. Every invocation generates fresh ephemeral
ML-DSA-65 keys, a random artifact, a legacy manifest, a signed v2 manifest, and
a cross-language vector. Do not use its keys for anything except tests.

```sh
npm exec --yes --package=node@26 -- \
  node .github/scripts/update-manifest-bridge.cjs fixture /tmp/sg-update-fixture

# Or omit the directory to let the CLI create a fresh temporary directory.
npm exec --yes --package=node@24.8.0 -- \
  node .github/scripts/update-manifest-bridge.cjs fixture
```

The fixture directory contains:

| File | Purpose |
| --- | --- |
| `fixture-artifact.bin` | Random artifact bytes; digest matches the manifests. |
| `latest.json` | Ephemeral legacy manifest, left unchanged by signing. |
| `latest-v2.json` | Signed v2 manifest for the fixture artifact. |
| `private-key.pk8.b64` | Ephemeral base64 PKCS8 private key for test signing. |
| `public-key.raw.b64` | Ephemeral raw 1952-byte public key, standard base64. |
| `vector.json` | `version`, `platform`, `url`, `sha256`, exact `statement`, `statementBase64`, `signature`, and file pointers. |

Cross-language test procedure:

1. Generate a fresh fixture directory with the command above (each run uses a
   new key pair and random artifact).
2. Read `vector.json`. Verify the signature in the other language with ML-DSA-65
   (FIPS 204), pure mode, empty context, over `statement` (the exact UTF-8
   bytes in `statementBase64`, including the trailing LF). The public key is the
   raw 1952 bytes in `public-key.raw.b64`; if the other library wants SPKI DER,
   prepend the 22-byte ML-DSA-65 SPKI prefix
   `308207b2300b0609608648016503040312038207a100`.
3. To test the other language's signing implementation, import
   `private-key.pk8.b64` (base64 PKCS8 DER), sign the same statement with
   empty context, and verify the resulting standard-base64 signature with the
   Node CLI (for example, write it into a fixture `latest-v2.json` signature
   field and run `verify` with `SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY`).
4. Also verify the fixture `latest-v2.json` directly with the Node CLI:

```sh
SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY="$(cat /tmp/sg-update-fixture/public-key.raw.b64)" \
  node .github/scripts/update-manifest-bridge.cjs verify \
  /tmp/sg-update-fixture/latest-v2.json /tmp/sg-update-fixture /tmp/sg-update-fixture/latest.json
```

The tests run without network access and without repository secrets:

```sh
npm exec --yes --package=node@24.8.0 -- node .github/scripts/update-manifest-bridge.test.cjs
npm exec --yes --package=node@26 -- node .github/scripts/update-manifest-bridge.test.cjs
```
