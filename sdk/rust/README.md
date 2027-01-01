# dstack SDK for Rust

Access TEE features from your Rust application running inside dstack. Derive deterministic keys, generate attestation quotes, create TLS certificates, and sign data—all backed by hardware security.

This directory is a **standalone Cargo workspace** (`dstack-sdk`, `dstack-sdk-types`, and a `no_std` check crate). It does not join the `dstack/` core workspace.
## Two API surfaces

The guest agent serves two surfaces on the same socket, selected by URL path,
and this SDK mirrors both:

| Client | Surface | Paths |
|---|---|---|
| `DstackClient` (= `DstackClientV1`) | `dstack.guest.v1` | `/v1/GetKey` |
| `DstackClientV0` | the frozen v0.5.11 API | `/GetKey`, also served at `/v0/GetKey` |

`DstackClient` is the recommended default and names the v1 surface.
`DstackClientV0` is legacy: that surface is closed, gains no methods, and exists
so a v0.5.x program keeps working unchanged.

> **The `DstackClient` alias flipped in 0.6.0.** It used to mean the v0 client.
> Code that called v0 methods through it now **fails to compile** rather than
> silently deriving different key material -- the v1 signatures differ, and
> `get_key` requires an explicit `algorithm`. To stay on the frozen surface,
> name `DstackClientV0`.

> **v1 keys are not v0 keys.** Deriving under the same name through
> `DstackClient` returns *different key material* than `DstackClientV0` does.
> This is deliberate -- the v0 KDF ignored the algorithm, so one secret served
> both curves -- and there is no compatibility mode. An application holding
> assets under a v0 key must migrate them with a transaction signed by the old
> key before cutting over. See [`docs/guest-api-v1.md`](../../docs/guest-api-v1.md).

The clients are transport mirrors, not a compatibility layer: neither
translates a call to the other, and each one's method set is exactly its
surface's.

## Installation

```toml
[dependencies]
dstack-sdk = { git = "https://github.com/Dstack-TEE/dstack.git" }
```

## Quick Start

```rust
use dstack_sdk::{dstack_client_v1::GetKeyConfig, DstackClient};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let client = DstackClient::new(None);

    // Derive an application key. `domain` is a caller-chosen
    // domain-separation string; `algorithm` is required.
    let config = GetKeyConfig::builder()
        .domain("storage-encryption")
        .algorithm("secp256k1")
        .build();
    let key = client.get_key(config).await?;
    println!("public key: {}", key.public_key);

    let info = client.info().await?;
    println!("app: {} ({})", info.app_name, info.app_id);
    Ok(())
}
```

Point it somewhere else with `DstackClient::new(Some("/custom/dstack.sock"))`
or an `http://` URL.

Requests have no timeout by default. Bound them with
`DstackClient::new(None).with_timeout(Duration::from_secs(30))`, using a limit
that fits the slowest call you make, such as `attest_gpu`. The timeout error
downcasts to `tokio::time::error::Elapsed`.

## API


```rust
use dstack_sdk::DstackClient;
use dstack_sdk::dstack_client_v1::{GetKeyConfig, IssueCertConfig};

let client = DstackClient::new(None);
```

#### `get_key(config: GetKeyConfig) -> GetKeyResponse`

```rust
let config = GetKeyConfig::builder()
    .domain("storage-encryption")
    .algorithm("secp256k1")
    .build();
let key = client.get_key(config).await?;
let private_key: Vec<u8> = key.key;        // 32 bytes
let public_key: Vec<u8> = key.public_key;  // SEC1 compressed, 32 raw for ed25519, FIPS 204 for ML-DSA
```

Every field the proto declares `bytes` is a `Vec<u8>` here, hex only on the
wire. `public_key` in particular is what the v1 key claim commits to, and the
claim is built over raw bytes -- handing it a hex string would build a claim
over 66 ASCII characters and produce a chain that silently never verifies.

`domain` is a caller-chosen domain-separation string -- not a DNS name and not a
path. Derivation is **flat**: `a/b` is unrelated to `a`, and no key derives
another. `algorithm` is required and must be `secp256k1`, `ed25519`, `ml-dsa-65` or `ml-dsa-87`; there is
no default and no `k256` alias, so a typo is an error rather than a key of the
wrong type.

`root_epoch` and `app_epoch` select the KMS root and application key epochs;
unset means the current ones. Set them only to reach a key from before a key
rotation, for example to migrate off it:
`GetKeyConfig::builder().domain("storage").algorithm("secp256k1").root_epoch(0).build()`.

`signature_chain` has two links: the app root key's signature over the v1 key
claim, then the KMS root key's signature over the app root public key.

#### `get_secret(config: GetSecretConfig) -> GetSecretResponse`

```rust
use dstack_sdk::dstack_client_v1::GetSecretConfig;

let config = GetSecretConfig::builder()
    .domain("storage-encryption")
    .length(32)
    .build();
let wrap = client.get_secret(config).await?;
let secret: Vec<u8> = wrap.secret;                    // 32 bytes
let epochs = (wrap.root_epoch, wrap.app_epoch);       // store these with the data
```

Use it, not `get_key`, for anything that must stay secret: an encryption key, a
MAC key, a seed. A secret has no public key and no signature chain, so there is
nothing to publish by accident. `length` is 16 to 64 bytes, and a shorter secret
is not the beginning of a longer one. The secret for a domain is unrelated to
every key of that domain.

The agent serves secrets only under a KMS root epoch of key format v2. Under any
other root the call fails with `HTTP 501`, and retrying does not help. An agent
that predates the method answers `HTTP 404`, `Service not found: GetSecret`.

A response always names both epochs, zero included, and the client rejects one
that does not. `Debug` of the response prints the length of the secret, never
its bytes.

#### `attest(report_data: Vec<u8>, include_boottime_gpu_evidence: bool) -> AttestResponse`

v1's only CVM attestation entry point. The attestation already carries the TDX
quote and the event log, and unlike v0's `get_quote` it answers on every
supported platform.

```rust
let result = client.attest(b"custom data".to_vec(), true).await?;
let attestation: Vec<u8> = result.attestation;

// Boot-time GPU evidence uses the same bundle shape `attest_gpu` returns, so
// one parser handles both. Empty when the flag was not set or the guest has no
// GPU output -- absence is the empty list, not a sentinel.
for bundle in &result.boottime_gpu_evidence {
    assert_eq!(bundle.format, dstack_sdk::dstack_client_v1::FORMAT_BOOTTIME);
    let nvattest_output = &bundle.evidence; // exact bytes from disk
}
```

Dispatch on `format`: `nvidia-nvattest-boottime-json-v1` is the record written
at boot, `nvidia-nvattest-collect-evidence-json-v1` is collected on demand
against a nonce you choose. A verifier for one does not appraise the other.

That evidence is **not** bound to `report_data` -- nvattest ran at boot against
its own nonce. Bind it by replaying the runtime event log and comparing sha256
of the bundle's **exact** `evidence` bytes against `evidence_sha256` in the
`gpu-attestation` event. Parsing and re-serializing the JSON first changes the
digest and breaks the comparison.

#### `attest_gpu(nonce: Vec<u8>) -> AttestGpuResponse`

Collects GPU evidence *now*, against a caller-chosen 32-byte nonce -- which the
boot-time evidence cannot answer, since it is a record written at boot.

```rust
let result = client.attest_gpu(vec![0xab; 32]).await?;
for bundle in &result.bundles {
    println!("{} / {}", bundle.vendor, bundle.format);
}
```

Returns vendor-native evidence, not a verdict: select a verifier by `vendor` and
`format`, then check the signature, certificate chain, measurements, and the
nonce embedded in the evidence.

#### `issue_cert(config: IssueCertConfig) -> IssueCertResponse`

Certificate issuance -- what v0 called `get_tls_key`, which named the by-product
rather than the request.

```rust
let cert = client
    .issue_cert(
        IssueCertConfig::builder()
            .subject("example.com")
            .usage_server_auth(true)
            .build(),
    )
    .await?;
```

The returned private key is freshly generated per call and is **not** derived
from the app identity: two identical requests produce two unrelated keys.
`get_key` is the method that derives a stable, attestable key.

#### `info() -> InfoResponse`

Identity and configuration, never attestation. The measurement registers and the
event log are deliberately absent -- they are attestation data, and this
response arrives over a local socket with nothing vouching for it. Ask `attest`
and verify.

`app_compose` is served directly here, rather than nested inside a `tcb_info`
JSON string as v0 did, and `compose_hash` is sha256 over its verbatim bytes.

`app_id`, `instance_id`, `compose_hash`, `device_id`, `os_image_hash` and
`mr_aggregated` are `Vec<u8>`, matching the proto. Use `hex::encode` when you
want them printable.

#### `version() -> VersionResponse`

Also the cheapest probe for whether an agent serves v1 at all.

## Development

For local development without TDX hardware, use the simulator:

```bash
git clone https://github.com/Dstack-TEE/dstack.git
cd dstack/sdk/simulator
./build.sh
./dstack-simulator
```

Then set the endpoint:

```bash
export DSTACK_SIMULATOR_ENDPOINT=http://localhost:8090
```

Run examples:

```bash
cargo run --example dstack_client_usage
```

---

## Migration from TappdClient

`TappdClient` is superseded. For new code use `DstackClient` (v1); for a
like-for-like swap that keeps the old semantics, use `DstackClientV0`:

```rust
// Before
use dstack_sdk::tappd_client::TappdClient;
let client = TappdClient::new(None);

// After
use dstack_sdk::dstack_client_v0::DstackClientV0;
let client = DstackClientV0::new(None);
```

Method changes:
- `derive_key()` → `get_tls_key()` for TLS certificates
- Socket path: `/var/run/tappd.sock` → `/var/run/dstack.sock`

## Legacy (v0, frozen)

Everything below is the **frozen v0.5.11 surface**, reached through
`DstackClientV0`. It is closed: no new methods, no behaviour changes. Use it
only if you need something v1 does not carry -- `sign`, `verify`, `emit_event`,
`get_quote` -- or to keep existing code working while you migrate.

```rust
use dstack_sdk::dstack_client_v0::DstackClientV0;

let client = DstackClientV0::new(None);
```

`get_key` with an `algorithm` other than `secp256k1`, `k256`, or `""`, and
`get_tls_key` with `not_before`, `not_after`, or `with_app_info(true)`, first
call `/Version`. If the probe fails, the SDK returns an error without
requesting a key or certificate. The fields shipped in dstack 0.5.6, but 0.5.7 was the
first release with this RPC on the guest socket. Upgrade 0.5.6 agents to use
these options; default requests still work without a probe.

### Derive Keys (v0)

`get_key()` derives deterministic keys bound to your application's identity (`app_id`). The same path always produces the same key for your app, but different apps get different keys even with the same path.

```rust
use dstack_sdk::dstack_client_v0::GetKeyConfig;

// Derive keys by path
let eth_key = client.get_key(GetKeyConfig::builder().path("wallet/ethereum").build()).await?;
let btc_key = client.get_key(GetKeyConfig::builder().path("wallet/bitcoin").build()).await?;

// Recover the key from before a KMS key rotation
let old_key = client
    .get_key(GetKeyConfig::builder().path("wallet/ethereum").root_epoch(0).app_epoch(0).build())
    .await?;
```

**`GetKeyConfig` fields:**
- `path`: Key derivation path (determines the key)
- `purpose` (optional): Included in signature chain message, does not affect the derived key
- `algorithm` (optional): `secp256k1` (default) or `ed25519`; `ed25519` needs an agent with the `Version` RPC (dstack 0.5.7+)
- `root_epoch`, `app_epoch` (optional): KMS key epochs to derive from; unset means the current ones

`get_key()` requests `secp256k1` unless `GetKeyConfig` sets `algorithm("ed25519")`. In v0, changing the algorithm does not change the derived secret; use distinct paths when keys must be independent.

**Returns:** `GetKeyResponse`
- `key`: Hex-encoded private key
- `signature_chain`: Signatures proving the key was derived in a genuine TEE

### Generate Attestation Quotes

`get_quote()` creates a TDX quote proving your code runs in a genuine TEE.
It needs Intel TDX: without it the call fails, and on GCP Confidential VMs it
returns the TDX quote alone, leaving out the vTPM quote GCP's verification also
binds. Call `attest()` in both cases.

```rust
let quote = client.get_quote(b"user:alice:nonce123".to_vec()).await?;
println!("{}", quote.event_log);
```

**Parameters:**
- `report_data`: Exactly 64 bytes recommended. If shorter, pad with zeros. If longer, hash it first (e.g., SHA-256).

**Returns:** `GetQuoteResponse`
- `quote`: Hex-encoded TDX quote
- `event_log`: JSON string of measured events

### Get Instance Info

```rust
let info = client.info().await?;
println!("{}", info.app_id);
println!("{}", info.instance_id);
println!("{}", info.tcb_info);
```

**Returns:** `InfoResponse`
- `app_id`: Application identifier
- `instance_id`: Instance identifier
- `app_name`: Application name
- `tcb_info`: TCB measurements (JSON string)
- `compose_hash`: Hash of the app configuration
- `app_cert`: Application certificate (PEM)

#### `attest(report_data: Vec<u8>) -> AttestResponse`
Generates a versioned attestation with a custom 64-byte payload.
- `attestation`: Hex-encoded attestation

No GPU-evidence flag on v0: that field is reserved on this surface, and only
`DstackClientV1::attest` honours it.

### Generate TLS Certificates

`get_tls_key()` creates fresh TLS certificates. Unlike `get_key()`, each call generates a new random key.

```rust
use dstack_sdk_types::dstack_v0::TlsKeyConfig;

let tls_config = TlsKeyConfig::builder()
    .subject("api.example.com")
    .alt_names(vec!["localhost".to_string()])
    .usage_ra_tls(true)  // Embed attestation in certificate
    .usage_server_auth(true)
    .build();

let tls = client.get_tls_key(tls_config).await?;

println!("{}", tls.key);                // PEM private key
println!("{:?}", tls.certificate_chain);  // Certificate chain
```

**TlsKeyConfig Options:**
- `.subject(name)`: Certificate common name (e.g., domain name)
- `.alt_names(names)`: List of subject alternative names
- `.usage_ra_tls(bool)`: Embed TDX quote in certificate extension
- `.usage_server_auth(bool)`: Enable for server authentication
- `.usage_client_auth(bool)`: Enable for client authentication

**Returns:** `GetTlsKeyResponse`
- `key`: PEM-encoded private key
- `certificate_chain`: List of PEM certificates

### Sign and Verify (v0 only)

`Sign` and `Verify` are v0 RPCs. v1 has neither: any caller that can reach the
socket can ask `get_key` for the private key and do both locally, so an RPC for
them would add a round trip without adding a capability.

```rust
let sign_resp = client.sign("secp256k1", b"my message".to_vec()).await?;
let signature = sign_resp.decode_signature()?;
let public_key = sign_resp.decode_public_key()?;

let verified = client
    .verify("secp256k1", b"my message".to_vec(), signature, public_key)
    .await?;
assert!(verified.valid);
```

`verify()` needs no key material and no attestation, and the agent's answer
arrives over the socket unattested -- a caller gains nothing over checking the
signature itself. It is kept because it is part of the frozen v0 surface.

To verify a **v1 signature chain**, do it yourself.
[`docs/guest-api-v1.md`](../../docs/guest-api-v1.md) specifies the rules
normatively: the claim encoding, the recovery step, and the trust anchor the
chain has to terminate at. This SDK deliberately ships no verification helper --
it mirrors an API surface, and verifying is the relying party's job.

### Blockchain adapters (v0-era)

`ethereum::to_account` is typed against the v0 `GetKeyResponse` and stays that
way. The v1 surface has no chain-related functionality: it returns key
material, and what an application builds from those bytes is its own business.

```rust
use dstack_sdk::dstack_client_v0::{DstackClientV0, GetKeyConfig};
use dstack_sdk::ethereum::to_account;

let client = DstackClientV0::new(None);
let key = client
    .get_key(GetKeyConfig::builder().path("wallet/ethereum").build())
    .await?;
let signer = to_account(&key)?;
println!("Ethereum address: {}", signer.address());
```


## License

Apache License 2.0

## Sealed environment variables

`seal_env` encrypts environment key/value pairs into a version-1 `.sealed-env`
JSON string using HPKE (X25519/HKDF-SHA256/AES-256-GCM). Supply an authenticated
32-byte public key and the root and app epochs it was issued for; this function
does not fetch or verify keys. Both epochs are bound into the HPKE info string,
and the guest decrypts with the key of the epochs the envelope names.

```rust
use dstack_sdk::seal_env;

fn sealed_config(
    trusted_public_key: &[u8; 32],
    root_epoch: u32,
    app_epoch: u32,
) -> anyhow::Result<String> {
    seal_env(&[("API_TOKEN", "example-value")], trusted_public_key, root_epoch, app_epoch)
}
```

For a KMS-signed response, construct `SealedEnvPublicKey` from its decoded fields
and call `verify_sealed_env_public_key` before sealing. Pass the expected app ID,
root and app epochs, the root epoch's independently trusted secp256k1 `VerifyingKey`, and
trusted current Unix time in seconds. Verification rejects a different signer,
epoch, app binding, signatures older than 300 seconds, or timestamps more than
60 seconds in the future. `recover_sealed_env_public_key` only recovers the
signer; it does not establish trust or freshness.

`seal_env_v2`, `SealedEnvPublicKeyV2` and `verify_sealed_env_public_key_v2` are
the version-2 counterparts for the response's `xwing_public_key` and
`xwing_signature`: the envelope uses the post-quantum hybrid X-Wing KEM
(ML-KEM-768 + X25519) with a 1216-byte public key. Use them by default. Seal version 1 only when the user asks
for it, for an image or KMS without version 2: the image's `sealed_env_versions`
comes from the host, so it must not select version 1, nor may missing X-Wing
fields.
