# Sealed environment variables

SealedEnv protects environment variables with HPKE and identifies the KMS root
and application key epochs needed to decrypt them. Plaintext remains inside the client and CVM;
the VMM stores and forwards ciphertext.

## Wire format

The `.sealed-env` file contains UTF-8 JSON:

```json
{"version":1,"root_epoch":3,"app_epoch":0,"enc":"<base64>","ciphertext":"<base64>"}
```

Version 1 fixes RFC 9180 Base mode with DHKEM(X25519, HKDF-SHA256),
HKDF-SHA256, and AES-256-GCM. `enc` is a 32-byte encapsulated key; `ciphertext`
includes the 16-byte authentication tag. Binary fields use standard padded
Base64. HPKE `info` is UTF-8 `dstack-sealed-env-v1:R:A`, where `R` and `A` are the canonical
decimal uint32 root and app epochs, with no leading zeros. AAD is empty.

Version 2 is identical except for the KEM and the `info` prefix: it uses the
hybrid post-quantum KEM X-Wing (ML-KEM-768 and X25519, KEM ID `0x647A`), so
`enc` is 1120 bytes, and `info` is `dstack-sealed-env-v2:R:A`. Ciphertext
stored on hosts is a harvest-now-decrypt-later target; version 2 keeps it
confidential against a future quantum attacker. Unknown envelope
versions are rejected; extra JSON fields may be ignored. This provides
confidentiality, not authentication of the person uploading the environment.

Plaintext uses the existing JSON representation:

```json
{"env":[{"key":"MESSAGE","value":"Hello"}]}
```

The guest still enforces the application's environment-name allowlist.

## Keys and signatures

`GetSealedEnvPubKey` is available on KMS and proxied by VMM. Its request contains
`app_id` (20 bytes) and an optional `app_epoch`. It always selects the current
root epoch, and the current app epoch unless `app_epoch` asks for an older one,
which a VM pinned to that app epoch needs; a future app epoch is refused. The KMS
signs the key of an older app epoch with the prefix
`dstack-sealed-env-pubkey-historical-v1` instead of `dstack-sealed-env-pubkey-v1`,
so a verifier expecting the current key rejects it even when the request was
altered in transit. Accept that prefix only for an app epoch the user chose,
never one the host reports. vmm-cli does: it accepts the prefix only for the
`--app-epoch` typed on the command line and refuses to seal at a pin only the
VMM reports. The VMM web UI verifies no signature; it trusts the key the VMM
returns over its own origin, and its update dialog prefills the pin the VMM
reports. The SDK verifiers accept only the current-epoch prefix. Historical
private keys for decryption and migration are obtained through `GetAppKey`, not
through either environment public-key endpoint. The response contains
`public_key`, `root_epoch`, `app_epoch`, `timestamp`, and `signature`, and
from KMS versions supporting SealedEnv version 2 also `xwing_public_key` and
`xwing_signature`.

For each app and version, the KMS derives a 32-byte receiver private key
directly from that epoch's P-256 CA private scalar using HKDF-SHA256:

- salt: ASCII `dstack-sealed-env-v1` or `dstack-sealed-env-v2`;
- IKM: the 32-byte P-256 private scalar;
- info: the raw 20-byte app ID.

That scalar's public key is published, so version 2 resists a quantum attacker
only under root epochs of [key format v2](app-key-epochs.md), where both keys
are derived from the app seed instead, under separate labels.

`GetAppKey` returns them alongside the legacy key: `sealed_env_key`, the
version 1 X25519 private key, and `sealed_env_xwing_key`, the version 2 X-Wing
private key (seed), whose public key is 1216 bytes. The two keys are
independent: a quantum attacker who recovers the version 1 key from its
published public key learns nothing about the version 2 key. A guest whose KMS
serves no `sealed_env_xwing_key` keeps re-sealing as version 1, and fails to boot
from a version 2 envelope. The legacy
key derivation remains unchanged at app epoch zero. `GetAppEnvEncryptPubKey`
rejects nonzero app epochs; use `GetSealedEnvPubKey` after app rotation.

The public-key response signs Keccak256 of this unambiguous byte sequence:

```text
"dstack-sealed-env-pubkey-v1:" || app_id[20] || root_epoch[4, big-endian]
    || app_epoch[4, big-endian] || public_key[32] || timestamp[8, big-endian]
```

For an app epoch older than the current one, the prefix is
`"dstack-sealed-env-pubkey-historical-v1:"` and the rest is unchanged.

`xwing_signature` signs the X-Wing key the same way, with the same timestamp
and `v2` prefixes (`dstack-sealed-env-pubkey-v2:` or
`dstack-sealed-env-pubkey-historical-v2:`):

```text
"dstack-sealed-env-pubkey-v2:" || app_id[20] || root_epoch[4, big-endian]
    || app_epoch[4, big-endian] || xwing_public_key[1216] || timestamp[8, big-endian]
```

The signing key is the selected epoch's secp256k1 root. The signature is
`r[32] || s[32] || recovery_id[1]`. Clients must compare the recovered signer
against an independently trusted epoch root key or pin. Recovering a signer
alone is not a trust decision. Clients should reject stale responses (default
maximum age 300 seconds, future clock tolerance 60 seconds).

## Image compatibility

New image `metadata.json` files declare `"sealed_env": true`; `ListImages` exposes
this flag. They also list the envelope versions the guest opens, as
`"sealed_env_versions": [1, 2]`; without the list, a `sealed_env` image opens
version 1 only. The VMM does not interpret this list: `ListImages` returns the
raw `metadata.json` as `description`. Image metadata comes from the host, so it
must not select a weaker version: clients seal with version 2 whenever the KMS
serves an X-Wing key, use the metadata only to fail early when the target image
cannot open that version, and use version 1 or the legacy format only when the
user asks for it. An image that does not report `sealed_env` opens legacy
encryption only, but a host can hide the flag, so its absence is an error too,
not a reason to fall back. In vmm-cli the user asks with `--sealed-env-version 1`
for version 1 and `--sealed-env-version 0` for the legacy format, and in the web
UI with the encryption selector next to the variables. A missing
`sealed_env_versions` may also come from an outdated VMM: up to 0.6.8 it sends
only the metadata fields it knows. The UI and CLI use the target
image for both creation and environment updates, including image changes.
SealedEnv requires its RPC: CLI and UI fail on any lookup error,
including "service not found". Such errors are not signed and must not select a
weaker encryption protocol; likewise, a missing `xwing_public_key` for such an
image must be an error, not a reason to fall back to version 1. Upgrade the KMS before submitting secrets for a
SealedEnv-capable image.

The VMM also enforces the flag for API callers and `dstack-vmm run`, including
existing SealedEnv files in a reused one-shot workdir. Creation, updates and image changes
through resize reject an effective SealedEnv file when the target image lacks the
capability, before writing files or changing resources. An update may replace it
with nonempty legacy `encrypted_env` while switching to an older image. Empty env
fields preserve the existing format. Guest `UpdateSealedEnv` uploads also
require a capable running image. The VMM does not check envelope versions; a
guest given a version it cannot open fails to boot.

Both SealedEnv versions always carry both epoch fields. The
receiver-key KDF appends `"app-epoch-v1:" || app_epoch[4, big-endian]` to its info
for nonzero app epochs; at zero its info is just the app ID. Signature and HPKE
contexts always include both epochs, including zero. Changing either epoch
invalidates the signature or ciphertext. See [application epochs](app-key-epochs.md)
for owner operations.

The browser UI receives the key through the same-origin VMM API and does not
independently verify the response signer or freshness. Its trust boundary includes
the VMM and the configured KMS connection; it does not provide the independently
pinned signer verification described above. Use the CLI with a trusted signer
allowlist, or an SDK verification helper with an independently trusted signer,
when that verification is required.

## File precedence and migration

A new guest chooses `.sealed-env` whenever that file exists. An empty, invalid,
or unreadable sealed file is an error; it must not fall back to a legacy file.
If no sealed file exists, the guest accepts `.encrypted-env` for compatibility.
The copy limits are 384 KiB for sealed JSON and 256 KiB for legacy ciphertext.

At boot, sealed ciphertext explicitly selects its historical root/app epoch pair. The
guest obtains that epoch's app key over the already trusted KMS connection,
decrypts, and seals to the current epoch as version 2, whatever the
version it opened. Legacy ciphertext uses the legacy
key path at app epoch zero, trying earlier root epochs when necessary. It is
converted to SealedEnv only when decrypted with a historical epoch. Ciphertext
already decryptable with the current keys is left unchanged, even in the legacy
format; an older KMS need not provide a SealedEnv key in that case.
A future epoch or failed authentication stops environment provisioning.

The guest sends `UpdateSealedEnv` through the host channel before application
code runs. The VMM binds the update to the VM's CID and a snapshot of both env
files, including presence. It accepts at most one update in the boot window;
an empty update closes the window without replacing files. Owner updates and
guest replacement share the VM launch lock so an owner change cannot be lost
between the snapshot comparison and write.

The window is guaranteed closed before application code runs: the VMM closes it
as soon as it identifies the VM and then always answers, logging why an env was
not stored, and the guest starts init scripts and containers only after an
answer, failing the boot if none comes after a few retries. A VMM that predates
`UpdateSealedEnv` has no window; the guest recognizes its unknown-method answer.

VM creation and update accept either `sealed_env` or legacy `encrypted_env`.
Supplying both nonempty fields is rejected. Writing one format removes the other:
an external legacy update after a guest sealed update therefore becomes the
sole environment for the next boot. Omitting both preserves existing files on
update. A replacement is safely written before the other file is removed;
filesystem errors are reported rather than ignored.

Old OS images understand only `.encrypted-env`, and images that list only version 1
cannot open a version-2 env. After conversion removes that
file, reverting to an old OS requires the owner to upload legacy ciphertext
again. Rotation does not revoke credentials exposed before migration, and
cannot erase old host snapshots.

## Scope of verification

Local tests exercise HPKE implementations with synthetic keys, signature
contexts, file precedence and update races. They do not establish production
TEE isolation or real-chain availability. The shared fixture under
`sdk/fixtures/sealed-env/` is public test data, never deployment key material.
