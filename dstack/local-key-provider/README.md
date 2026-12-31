# local-key-provider

`local-key-provider` is dstack's SGX-backed bootstrap key provider for TDX
guests. It is protocol- and cryptography-compatible with the former external
`gramine-sealing-key-provider`, but its source and build are maintained in the
dstack repository.

For each request it:

1. verifies the guest's TDX quote with DCAP and refuses a TD that is in debug
   mode or was launched by a non-production TDX module;
2. checks that the SGX and TDX quotes carry the same quoting-enclave ID;
3. derives a 32-byte key as `SHA-256(SGX sealing key || MRTD || RTMR0..3)`;
4. encrypts the key to the guest, with HPKE X-Wing when the guest supports it
   and the legacy libsodium sealed box otherwise (see
   [Sealing-key transport](#sealing-key-transport)); and
5. returns the ciphertext with an SGX quote binding its SHA-256 digest.

The derivation covers MRTD and the RTMRs but not `TD_ATTRIBUTES`, and it stays
that way for compatibility with keys already in use. A debug TD running the
same image would therefore derive the production TD's key. dcap-qvl rejects
debug TDs by default; step 1 also checks the TD attributes and TDX module
itself, so the key does not depend on that default.

The wire protocol remains a four-byte big-endian JSON length followed by a
`{"quote":[...]}` request. The response contains `encrypted_key` and
`provider_quote` byte arrays. A guest that supports X-Wing adds
`xwing_public_key` to the request, and gets `kem` and `enc` in the response.

## Sealing-key transport

The encrypted key crosses the host, which can record it. A libsodium sealed box
relies on X25519 alone, so a future quantum computer could open a recorded box
and recover the CVM's disk key. Current guests and providers therefore use HPKE
(RFC 9180, base mode) with the X-Wing hybrid KEM (ML-KEM-768 + X25519),
HKDF-SHA256, AES-256-GCM, and the info string `dstack-sealing-key-v1`.

The 1216-byte X-Wing public key does not fit in the 64-byte TDX report data,
so the guest binds it by hash:

| Field | Content |
| --- | --- |
| TDX `report_data[..32]` | Ephemeral X25519 public key (legacy sealed box) |
| TDX `report_data[32..64]` | `SHA-256("dstack-sealing-key-v1/xwing-public-key:" \|\| xwing_pk)` |
| SGX `report_data[..32]` | `SHA-256(encrypted_key)` |
| SGX `report_data[32..64]` | X-Wing: `SHA-256("dstack-sealing-key-v1/xwing-response:" \|\| enc)`; legacy: zero |

The provider handles a request as follows:

- `xwing_public_key` present: it must match TDX `report_data[32..64]`, or the
  request is refused. The response has `kem = "xwing"`, the HPKE `enc`, and the
  HPKE ciphertext in `encrypted_key`.
- `xwing_public_key` absent and TDX `report_data[32..64]` zero (a guest that
  predates X-Wing): legacy sealed box, with no `kem` or `enc` fields.
- `xwing_public_key` absent but TDX `report_data[32..64]` set: the request is
  refused. The guest asked for X-Wing and something on the host dropped the
  key; a legacy answer would hand the host a ciphertext that is not
  quantum-safe.

The guest checks the SGX quote, then opens the format `kem` names: `xwing`
requires the SGX quote to commit to `enc`, an empty `kem` opens a legacy sealed
box and requires the upper half of the SGX report data to be zero, and any other
value is refused.

### Compatibility

The VMM checks the length of `xwing_public_key`, then forwards it, `kem`, and
`enc` unchanged.

| Guest | VMM | Provider | Result |
| --- | --- | --- | --- |
| old | any | any | Legacy sealed box |
| new | new | new | X-Wing |
| new | new or old | old | Legacy sealed box; the old provider ignores the new request field |
| new | old | new | Refused: the old VMM drops `xwing_public_key`. Upgrade the VMM before or with the provider |

A new guest accepts a legacy answer, because an old provider is the only one
that sends it one. The host can therefore downgrade a new guest by routing it
to an old provider build. That build has a different MRENCLAVE, so it derives
a different key than the current provider: an existing disk does not unlock,
and the provider's MRENCLAVE that the guest records in RTMR3 shows which
provider issued the key.

Use the `build/` directory's Docker Compose configuration to build and run the
provider under Gramine. The container build uses the repository workspace's
`Cargo.toml` and `Cargo.lock` instead of a second build-only manifest or
lockfile.

Tagged releases (`local-key-provider-v*`) publish the image as
`ghcr.io/dstack-tee/local-key-provider:<version>`. The corresponding GitHub
release records the image digest and enclave measurements, attaches the full
SIGSTRUCT metadata, and links to its Sigstore build-provenance attestation.
