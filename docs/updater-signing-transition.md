# Updater signing transition: Minisign/Ed25519 to ML-DSA

**Status: historical design, not the deployed protocol.** The opt-in bridge now
uses the [signer contract](../.github/scripts/update-manifest-bridge.md) and
[Rust verifier](../src-tauri/src/update_bridge.rs), not the proposed wire
format below. See the [operator guide](../docs-site/content/crypto-transition.md)
for build settings and rollout gates. Production release automation still
publishes the legacy manifest only. Do not distribute a bridge build until
both manifests are produced and verified for every supported update channel.

The target is ML-DSA-65 as specified by [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final),
with an application-owned update statement alongside the existing Tauri
updater. This is a cryptographic-agility change, not a claim that a particular
NIST compliance date applies to Sungrazer SSH. No calendar deadline is used in
this plan: its gates are shipped versions, tests, and an explicit support
decision. NIST's [Crypto Transitions project](https://csrc.nist.gov/projects/crypto-transitions)
is background material; any future scheduling decision should be taken from
the primary NIST publications rather than from dates quoted in commentary.

## Summary

The updater currently trusts one verifier and one key: the minisign Ed25519
public key embedded in `tauri.conf.json`. The pinned Tauri plugin accepts one
`signature` string per platform and verifies it with Ed25519 only. It has no
hook for a second algorithm and no way to make the built-in installer accept a
release without the minisign signature.

A direct key swap or an ML-DSA-only release would therefore strand every
already-installed app: those apps can verify only the existing Ed25519 key and
cannot verify ML-DSA at all. The safe route is a bridge release that still
arrives through the old trust path, then a separate manifest for clients that
understand a stronger signature, then retirement of the old path only after
the supported-client floor has moved. The exit from the old path is an
explicit end-of-support decision, not something the repository can infer:
there is no adoption telemetry.

## What is pinned today

Repository facts and the exact verifier source are the basis for this design.

| Layer | Pinned fact | Consequence |
| --- | --- | --- |
| Rust dependency | `tauri-plugin-updater = "2.14.1"` in [`src-tauri/Cargo.toml:29`](../src-tauri/Cargo.toml#L29), locked to 2.14.1 in [`Cargo.lock:4017-4021`](../src-tauri/Cargo.lock#L4017-L4021) | The verifier cannot be upgraded by changing the manifest; changing it means changing the app or pinning a different implementation. |
| Minisign implementation | `minisign-verify 0.3.0`, locked at [`Cargo.lock:2192-2196`](../src-tauri/Cargo.lock#L2192-L2196) | The verification algorithm is fixed by the dependency and the locked source. |
| Manifest shape | Tauri's `ReleaseManifestPlatform` has exactly `url` and one `signature: String` ([pinned source](https://github.com/tauri-apps/plugins-workspace/blob/128190689dbe59b59d344e01bf07b00862aa3791/plugins/updater/src/updater.rs#L80-L102)) | There is no standard field for multiple signatures or an algorithm identifier. Extra JSON fields are not part of Tauri's verified input. |
| Key configuration | One `pubkey` string ([configuration](https://github.com/tauri-apps/plugins-workspace/blob/128190689dbe59b59d344e01bf07b00862aa3791/plugins/updater/src/updater.rs#L348-L352)); the app embeds it in [`tauri.conf.json:30-33`](../src-tauri/tauri.conf.json#L30-L33) | One installed build trusts one compiled-in verification key. Updating configuration does not update old installations. |
| Signature verification | `verify_signature` decodes the key and signature, calls `PublicKey::verify(..., true)`, and only then reads the trusted comment for the signed version ([pinned source](https://github.com/tauri-apps/plugins-workspace/blob/128190689dbe59b59d344e01bf07b00862aa3791/plugins/updater/src/updater.rs#L1893-L1916)) | The signature is over the artifact (or its BLAKE2b hash), plus a separate Ed25519 global signature over the trusted comment. The manifest itself is not signed. |
| Algorithm set | The minisign decoder accepts only algorithm bytes `0x45 0x64` (legacy, raw Ed25519) and `0x45 0x44` (prehashed Ed25519), then verifies both signatures with `ed25519::verify` ([pinned source](https://github.com/jedisct1/rust-minisign-verify/blob/96b921399b87b29e29cb5dc948b99b465ca58489/src/lib.rs#L255-L258), [verification](https://github.com/jedisct1/rust-minisign-verify/blob/96b921399b87b29e29cb5dc948b99b465ca58489/src/lib.rs#L334-L370)) | ML-DSA, SLH-DSA, and any other signature family are rejected as unsupported algorithms, not merely as bad signatures. |
| Install path | `Update::download` verifies bytes, `Update::install` verifies them again, and `download_and_install` uses the same verifier ([pinned source](https://github.com/tauri-apps/plugins-workspace/blob/128190689dbe59b59d344e01bf07b00862aa3791/plugins/updater/src/updater.rs#L891-L924)) | A new pre-check can add a requirement before installation, but the built-in install still requires the old signature. Removing that requirement requires replacing or patching this path. |
| Version binding | `require_signed_version` is optional and defaults to `false` ([pinned configuration](https://github.com/tauri-apps/plugins-workspace/blob/128190689dbe59b59d344e01bf07b00862aa3791/plugins/updater/src/config.rs#L117-L135)); the app does not set it in `tauri.conf.json` or its builder | The existing app does not require the signature's trusted comment to bind the announced version. The new verifier must always bind the version. |
| CI signing | [`build-installers.yml:15-18`](../.github/workflows/build-installers.yml#L15-L18) passes one `TAURI_SIGNING_PRIVATE_KEY` secret; the build runs the Tauri CLI with `--locked` and uploads the generated `.sig` files ([`build-installers.yml:112-137`](../.github/workflows/build-installers.yml#L112-L137)) | CI has one signer and produces one Ed25519 signature per updater artifact. There is no second signer or algorithm step. |
| Manifest composition | [`build-update-manifest.cjs:49-62`](../.github/scripts/build-update-manifest.cjs#L49-L62) copies each artifact's `.sig` verbatim into the single `signature` field | Adding an ML-DSA signature requires a new producer and consumer; the current script cannot express one. |
| Post-publish check | [`verify-update-manifest.cjs`](../.github/scripts/verify-update-manifest.cjs) checks the manifest version, URL prefixes, signature string length, and asset reachability; it does not verify a signature cryptographically | A green release check currently does not prove that an artifact verifies under either key. |
| Update clients | [`updates.rs:289-295`](../src-tauri/src/updates.rs#L289-L295) chooses `latest.json` or the tag-specific `latest.json`; [`updates.rs:340-375`](../src-tauri/src/updates.rs#L340-L375) builds the updater and calls `download_and_install` | Both stable and prerelease channels consume the same single-signature format. A new channel needs its own endpoint selection, not just a new asset. |

The pinned plugin documentation is [Tauri updater 2.14.1](https://docs.rs/tauri-plugin-updater/2.14.1/tauri_plugin_updater/).
The source permalinks above are pinned to the commit recorded in the crate
metadata, not to a moving branch.

## Why direct cutover is not safe

1. **Old apps cannot learn a new key from a release they cannot verify.** If
   the manifest switches to a new Ed25519 key or to ML-DSA, the old app reads
   the manifest and then verifies the artifact with the pinned verifier. It
   fails before installation. Replacing `pubkey` in the repository only
   affects builds made after the replacement.

2. **The Tauri manifest has one signature slot.** Putting a second signature
   in an extra field would be ignored by the old app. It would also not be
   verified by the old plugin. Adding it is compatible only for a new client
   that reads and verifies it.

3. **The stock installer always requires the old verifier.** A bridge can call
   the PQ verifier after `Update::download` and before `Update::install`, but
   `install` still invokes the minisign check. This is useful for a
   dual-signature bridge; it cannot produce a PQ-only client. That requires
   upstream support or a reviewed, pinned fork of the updater install path.

4. **A dual-signed release is only as strong as both required signatures.**
   During the bridge phase, requiring both Ed25519 and ML-DSA protects against
   an Ed25519-only compromise. It does not improve signing-key custody: CI
   holds both private keys, so compromise of the release job compromises both.
   Key isolation is a separate change.

5. **There is no adoption measurement.** This is a desktop app with no update
   telemetry. GitHub download counts do not prove which versions are running.
   Any assertion that "all users have the bridge" is therefore unsupported.
   The old path can only be retired by a deliberate support cutoff after which
   old clients stop receiving updates.

## Proposed target

### Signature algorithm and signed statement

Use ML-DSA-65 for the new signature. It is specified in
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), and its signature is
verified over a byte string constructed by the application, not over a
JSON serialization of the manifest.

Each platform entry carries a signed statement with these exact ASCII fields,
in this order, separated by LF, with a trailing LF:

```text
sungrazer-update/v1
version=<version>
target=<Tauri target>
sha256=<lowercase SHA-256 hex>
length=<decimal byte count>
```

The first line is domain separation. `version` is canonical semantic version
without a leading `v`; `target` is the exact Tauri target string such as
`windows-x86_64`; `sha256` is lowercase hex and `length` is decimal without
leading zeros. The bytes are signed exactly as shown. The verifier reconstructs
the statement from typed, bounded fields and rejects missing, duplicate,
unknown, or malformed fields rather than re-serializing untrusted JSON.

The version and artifact digest are inside the signature. `pub_date`, notes,
and the download host are not security inputs. The URL may move between
equivalent hosts; the downloaded bytes must still match the signed `sha256`
and `length`, and the signed `target` and `version` must match the selected
entry and the release being offered.

### Manifest shape

Use a separate manifest path, `latest-v2.json`, rather than changing what old
clients fetch at `latest.json`. The v2 manifest is a superset of the current
Tauri shape during the bridge, so the stock plugin can still parse its
compatibility fields:

```json
{
  "schema": "sungrazer-update/v2",
  "version": "X.Y.Z",
  "pub_date": "<RFC 3339 timestamp>",
  "platforms": {
    "linux-x86_64": {
      "url": "https://github.com/SpawnInsane/sungrazer-ssh/releases/download/vX.Y.Z/...",
      "length": 123456789,
      "sha256": "<64 lowercase hex characters>",
      "signature": "<legacy minisign signature for the Tauri plugin>",
      "signatures": [
        {
          "algorithm": "ml-dsa-65",
          "keyId": "update-pq-1",
          "value": "<base64 ML-DSA signature>"
        },
        {
          "algorithm": "minisign-ed25519",
          "keyId": "<current minisign key id>",
          "value": "<same value as signature>"
        }
      ]
    }
  }
}
```

The `signature` member is the compatibility path for the stock Tauri
verifier; `signatures[].value` for `minisign-ed25519` must equal it. The
signer and tests must derive both from the same `.sig` bytes and reject a
mismatch. The ML-DSA signature is over the statement above, not over this
JSON. The signature list is not an algorithm-negotiation offer: the client
checks the set required by its compiled policy and fails closed if a required
entry is missing, duplicated, has an unknown key id, or uses an unexpected
algorithm.

A separate `latest-v2.json` lets the bridge choose the new endpoint without
changing the bytes old clients read. It also lets maintainers freeze the
legacy manifest independently. During dual publication, both manifests must
describe the same release and artifacts. After the bridge phase, the legacy
manifest can be left at its last signed release while the v2 manifest moves
forward. No fallback from v2 to `latest.json` is allowed once a client has
enabled the new policy; a fallback would silently discard the PQ requirement.

### Trust store and policy

The new build embeds an update trust store containing labeled public keys:

```text
legacy-minisign/<key id>   current Ed25519 minisign key
ml-dsa-65/<key id>         one or more ML-DSA-65 update keys
```

Keys are selected by exact `(algorithm, keyId)`, not by looking for the first
signature that verifies. The compiled policy selects one of three states:

- **legacy:** current behavior only; used by pre-bridge builds, not by the new
  client after it ships.
- **dual:** require one valid ML-DSA-65 signature and one valid minisign
  Ed25519 signature over the same artifact and statement.
- **pq-only:** require a valid ML-DSA-65 signature; ignore a legacy signature
  as evidence for acceptance. It may remain present only for other clients.

The bridge uses **dual**. A native build uses **pq-only**. The old client has
no policy state; it continues to use only the minisign signature in
`latest.json`.

The verifier must enforce all of the following before install:

- strict decoding of the manifest and statement fields, with bounded sizes;
- exact algorithm and key-id match against the compiled trust store;
- signature verification performed by the reviewed ML-DSA implementation,
  not by comparing signature bytes in application code;
- SHA-256 and byte length recomputed from the downloaded artifact;
- exact target match and semantic-version match between manifest, signed
  statement, and the release being installed;
- no acceptance of a signature made over a different statement, a different
  artifact, a different target, or an earlier version;
- a maximum of one accepted signature per required algorithm, with duplicate
  entries rejected rather than resolved by preference.

The last two rules are important for upgrades: a replay of an older, validly
signed artifact must not satisfy a newer manifest merely because its signature
verifies. The implementation must consume the statement produced alongside
the manifest, not trust a separately supplied digest.

## Phased rollout

Each phase has an explicit stop condition. None of the production steps is
part of this document change.

### Phase 0: design and inventory (this note)

No runtime or workflow change. Record the pinned verifier facts, the current
key's public identifier, and the release paths. Exit when the repository and
CI owners agree on the bridge and retirement policy.

### Phase 1: dormant verifier and test vectors

Add a Rust verifier module and a signer fixture, initially unreachable from
the update command. It has no production key and no effect on `latest.json`.
Use only generated test keys and fixed test artifacts.

Exit when unit tests cover successful ML-DSA, successful minisign, dual
acceptance, every rejection case in the next section, and a cross-language
vector generated by the same signer used by CI. Tests run without network and
without any repository signing secret.

### Phase 2: bridge release B

1. The existing Tauri CLI builds and signs each artifact with the current
   minisign key, producing the same `.sig` files as today.
2. A new, reviewed signer signs the canonical statement with a newly generated
   ML-DSA-65 update key. The new private key is a separate release secret,
   scoped to the installer-build job and never present in pull-request jobs or
   the dependency cache.
3. CI publishes `latest-v2.json` with both signatures and keeps
   `latest.json` unchanged for pre-bridge clients.
4. Bridge B is built from the current release line and signed with the current
   minisign key. It contains the ML-DSA public key and the new verifier. Its
   update flow downloads with the stock updater, verifies the ML-DSA
   statement, and then lets the stock installer perform its existing
   minisign verification. It requires **both** signatures and uses the
   `latest-v2.json` endpoint on both stable and prerelease channels.
5. The current app can update to B through `latest.json`; B can update only
   through `latest-v2.json`. No old client is asked to understand ML-DSA.

Exit when test installers for all supported targets have passed the upgrade
matrix below, B has been available through the prerelease channel, and a
review has confirmed that a missing or invalid ML-DSA signature stops the
install before any installer process runs. A dual release is still required
for every release during this phase.

### Phase 3: native verification and install

This is the first phase that can stop requiring the legacy signature inside
the client. The pinned plugin cannot do it. Choose one of these reviewed
routes before starting:

- upstream a multi-signature or verifier-hook capability into Tauri and pin
  the implementing version; or
- vendor a narrowly patched, commit-pinned updater implementation that adds
  the verifier policy but keeps the existing platform extraction and install
  behavior.

The patch must not merely check ML-DSA before calling the stock install:
that leaves the legacy signature as a mandatory gate. The native path must
own download, verification, and install, and must show that the legacy check
can be disabled only when the compiled policy is `pq-only`.

Publish native releases through `latest-v2.json` first. Keep dual signatures
available for bridge B and pre-bridge clients, and keep `latest.json`
available for clients that have not reached B. Exit when native builds pass
the same upgrade matrix with the legacy signature removed from the v2 entry in
a test channel. A client that cannot verify the PQ-only entry must fail
closed; it must never fall back to `latest.json`.

### Phase 4: retire the legacy path

After an explicit support decision, stop publishing `latest.json` for new
releases, stop creating new minisign signatures, remove the legacy secret from
the release jobs, and eventually remove the legacy key and verifier from new
builds. Keep the final legacy-signed release available if old installers need
a manual recovery path.

This phase has a hard limitation: an old installation that never reached B
has no way to verify a PQ-only release. Once `latest.json` stops carrying a
legacy signature, that installation can no longer update automatically.
Retiring the key does not retroactively protect that installation, and an
attacker with a future forgery capability could still target its pinned
Ed25519 trust. The cutoff is therefore end-of-support for those versions, not
a cryptographic upgrade of them. Announce the support boundary and the manual
download path before removing the signature; do not describe the retirement
as full-client coverage.

Rollback policy is also explicit. Before Phase 4, a bad v2 release can be
replaced by a corrected dual-signed v2 release, or old clients can continue
on the legacy manifest. A new client must never use the legacy manifest as an
automatic fallback. After Phase 4, recovery requires a maintained native
client or a manual installer; there is no safe "turn Ed25519 back on" switch
without reissuing a bridge under the old trust path.

## CI changes to make in the implementation task

These are proposed changes for later, not edits made here:

- Add a signer invoked after the Tauri build. It emits the canonical
  statement, ML-DSA signature, and v2 entry; one Rust implementation serves
  both signing and verification so the statement bytes cannot drift between
  languages.
- Extend the manifest builder to produce both files from the same signed
  artifact set. It must fail when any required signature is absent, when the
  two copies of the legacy signature disagree, or when a platform's artifact
  is missing.
- Extend the post-publish verifier to download each referenced artifact and
  verify the full policy, not merely check that a `.sig` URL returns 200.
  Public keys are not secrets and can be passed to this check; private keys
  must never reach the verification job.
- Keep the existing secret boundary from [`SECURITY.md`](../SECURITY.md):
  packaging jobs are read-only; only release jobs may write. Add the ML-DSA
  private key only to the jobs that produce signed installers, never to
  pull-request jobs or cache keys.
- Cover both the stable endpoint and the prerelease tag endpoint in workflow
  tests. A fix that works only for `releases/latest` is incomplete.

## Testing plan

### Verifier tests

Use fixed test keys and artifacts committed as fixtures, not production keys
or generated keys per test run. The same fixtures must cover both algorithms
and a cross-language vector from the CI signer.

Required cases:

- valid single legacy signature;
- valid single ML-DSA signature over the exact statement;
- valid dual signatures for the same artifact, target, and version;
- valid ML-DSA with a wrong target;
- valid ML-DSA with a changed version, digest, length, or domain prefix;
- a valid signature from an earlier release replayed for a newer manifest;
- a manifest version inflated while the artifact and signature are older;
- an ML-DSA signature from an unknown key id, a different key in the trust
  store, and a malformed or truncated signature;
- a minisign signature with the wrong key id, an unsupported algorithm byte,
  or a corrupted trusted comment;
- missing ML-DSA in dual and pq-only modes; missing legacy in dual mode;
- duplicate ML-DSA entries and entries in an unexpected order; no policy may
  choose one leniently;
- unknown JSON fields, duplicate JSON keys, non-canonical base64, invalid
  UTF-8, oversized manifests, and oversized signatures;
- `v1.2.3` versus `1.2.3`, prerelease ordering, and build metadata where the
  semver policy defines equality;
- every rejection happens before an installer process is started or an
  existing installation is modified.

The signer must sign the statement bytes it emits. Tests must not rebuild a
statement from JSON and assume the serialization is identical. Signature
values are not required to be byte-identical across signing runs if the
chosen ML-DSA implementation uses randomized signing; compare verification
results and signed statements, not ciphertext bytes.

### Repository and CI tests

- Add Rust tests beside the verifier and update command, and run them with the
  existing `cargo test` job.
- Extend [`build-update-manifest.test.cjs`](../.github/scripts/build-update-manifest.test.cjs)
  so its dummy signatures are replaced or supplemented with real fixture
  verification. Keep its existing checks that stable download aliases are
  never updater payloads and that a missing signature fails the build.
- Add a positive and negative test for `verify-update-manifest.cjs`: a valid
  dual manifest passes, while a manifest with a valid-looking but
  cryptographically invalid signature, an absent second signature, a wrong
  digest, or a mismatched version fails.
- Run the script tests without secrets. Production release jobs get only the
  public verification material; signing jobs get the private material.
- Add a workflow dry run using a throwaway key pair and a non-production
  channel or local HTTPS fixture. It must not publish to the project's stable
  release channel, replace the production secret, or change
  `tauri.conf.json`.

### End-to-end upgrade matrix

Build old, bridge, and native test versions with throwaway keys. Run the
matrix on Windows, macOS (including both architectures covered by the
universal artifact), and Linux. The important assertions are which version
is installed and which failures leave the previous binary intact:

| From | To | Expected result |
| --- | --- | --- |
| Current legacy app | Bridge B | Succeeds via `latest.json`; B starts with the new verifier and endpoint. |
| Bridge B | Dual-signed release C | Succeeds only when both signatures verify. |
| Bridge B | C with valid legacy signature, invalid ML-DSA | Rejected before install. |
| Bridge B | C with valid ML-DSA, invalid legacy signature | Rejected before install. |
| Bridge B | C with correct signatures, altered artifact | Rejected at the digest/length check. |
| Bridge B | C with correct signatures, altered version or target in the manifest | Rejected before install. |
| Native build | PQ-only release D | Succeeds without a legacy signature; no fallback to `latest.json`. |
| Native build | D with valid legacy but invalid ML-DSA | Rejected. |
| Current legacy app | D with no legacy signature in `latest.json` | Expected to stop updating; no install, no partial replacement. |
| Any supported client | Corrupt or truncated download | Rejected; previous installation remains runnable. |

Prerelease and stable selection must be exercised separately: the prerelease
path resolves a tag-specific manifest, while the stable path uses the
`releases/latest` manifest. Test that v2 selection does not accidentally send
a prerelease build to a stable-only endpoint or accept a release from the
wrong channel.

## Decisions still required

1. Whether Phase 3 is delivered by upstream Tauri support or a pinned in-repo
   patch, and who owns that fork's security review and updates.
2. The exact ML-DSA-65 implementation, its reviewed version, and the key
   generation/backup procedure. None is currently a dependency of the desktop
   app.
3. The support boundary for pre-bridge versions and the communication plan
   for users who do not install B before the legacy signature is retired.
4. Whether the v2 trust store starts with one ML-DSA key or an overlapping
   pair for future key rotation. That choice must be made before the first
   production signing change, not after clients ship.

The answer to each is a prerequisite for the next phase, not a reason to
switch the production signer now.
