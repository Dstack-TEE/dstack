# dstack Chunked Encryption Format

`dstack-util encrypt` and `dstack-util decrypt` use a chunked format for
bounded-memory encryption of arbitrary data. It uses the app-scoped receiver
keys of environment variables, but it is a separate wire format. Version 1, the
default, is post-quantum: like [SealedEnv](sealed-env.md) version 2, it uses the
hybrid KEM X-Wing. Version 0 uses X25519 only.

The header and frame metadata are defined with `binrw`, the fixed-layout binary
codec already used by dstack. Fixed-width integers use little-endian encoding.
The nonce construction below deliberately uses a big-endian chunk index so its
byte representation follows counter order.

## Header

| Field | Size | Description |
|---|---:|---|
| Magic | 8 bytes | ASCII `dstkscrt` |
| Version | 1 byte | Format version, `0` or `1` |
| Key establishment | 32 or 1128 bytes | Depends on the version, see below |
| Nonce prefix | 8 bytes | Random prefix shared by all chunks |
| Chunk size | 4 bytes | Maximum plaintext bytes in each chunk |

Version 0 carries the sender's 32-byte ephemeral X25519 public key. The X25519
shared secret with the app's legacy environment key is used directly as the
AES-256-GCM key, matching the encrypted environment variable protocol.

Version 1 carries the KMS root epoch (4 bytes), the app epoch (4 bytes) and a
1120-byte X-Wing encapsulated key. The sender sets up an RFC 9180 Base-mode
HPKE context with X-Wing, HKDF-SHA256 and AES-256-GCM to the app's SealedEnv version 2
receiver key of those epochs, with `info` set to UTF-8
`dstack-encrypted-stream-v1:R:A` (decimal epochs, as in SealedEnv). The
AES-256-GCM key is the 32-byte HPKE export with exporter context
`dstack-encrypted-stream-key`. Exporting the key, rather than sealing a random
content key with the HPKE context, adds no bytes or AEAD operation and is the
RFC 9180 mechanism for deriving keys for another protocol; the chunk layer
keeps its own nonces. The `info` label keeps a stream key apart from any
SealedEnv key derived from the same receiver key, and binds both epochs:
changing them in the header makes decryption fail.

## Frames

Each frame contains:

| Field | Size | Description |
|---|---:|---|
| Flags | 1 byte | Bit 0 marks the final chunk; all other bits must be zero |
| Plaintext length | 4 bytes | Number of plaintext bytes in this chunk |
| Ciphertext and tag | `plaintext length + 16` bytes | AES-256-GCM output |

The 12-byte nonce is `nonce_prefix || chunk_index`, where `chunk_index` is a
4-byte integer starting at zero. The authenticated additional data is:

```text
header || chunk_index || flags || plaintext_length
```

Every non-final frame must contain exactly `chunk_size` plaintext bytes. The
final frame may be shorter or empty. A final frame is always emitted, including
for empty input and for input whose length is an exact multiple of the chunk
size. Missing final frames, trailing data, unknown flags, and authentication
failures are rejected.

## CLI

Encrypt data after retrieving the app public key over verified TLS. Version 1
uses the current-epoch X-Wing key of `GetSealedEnvPubKey`; version 0 uses
`GetAppEnvEncryptPubKey`:

```bash
dstack-util encrypt \
  --kms-url https://kms.example.com \
  --app-id "$APP_ID" \
  --kms-pubkey "$TRUSTED_KMS_SIGNER_PUBKEY" \
  --input plaintext.bin \
  --output ciphertext.bin
```

`--kms-pubkey` is the trusted compressed secp256k1 public key used to verify the
KMS response's timestamped signature: `xwing_signature` with the
`dstack-sealed-env-pubkey-v2` prefix for version 1. A KMS that serves no X-Wing
key is an error, not a fallback. Pass `--stream-version 0` only for a CVM image
whose `decrypt` predates version 1. For a KMS using a private CA, also pass
`--root-ca ca.pem`. Decrypt inside the CVM:

```bash
dstack-util decrypt --input ciphertext.bin --output plaintext.bin
```

`decrypt` reads both versions. It opens version 1 with the CVM's own SealedEnv
key, so the header's epochs must match the epochs the CVM booted with; after a
root or app key rotation, encrypt the data again. `decrypt` detects the magic string automatically. Inputs without the magic are
handled as the legacy encrypted-environment format. Hex input remains available
through `--hex`, but it is decoded in memory and should not be used for large
files.

Successfully authenticated chunks are written as they are processed. If a
later chunk is corrupt or the final frame is missing, stdout or a file may
therefore contain an authenticated but incomplete plaintext prefix. Callers
must check the command's exit status and discard all output on failure.
