# Post-quantum readiness

dstack migrates to post-quantum cryptography in the order of exposure. Key
exchange and encryption come first, because an adversary can record ciphertext
today and decrypt it once a cryptographically relevant quantum computer exists
(harvest now, decrypt later). Signatures come second: a forged signature needs a
quantum computer at the time of the attack, so they only have to be replaced
before one exists.

dstack uses hybrid constructions that pair a classical algorithm with ML-KEM
(FIPS 203), so a break of either one alone does not expose traffic. This
follows the IETF hybrid key exchange drafts and the X-Wing KEM.

Progress is tracked in [#1738](https://github.com/Dstack-TEE/dstack/issues/1738).

## Confidentiality

| Data | Path | Status |
|---|---|---|
| KMS and gateway RPCs, including key delivery to CVMs and KMS replication (RA-TLS) | TLS 1.3 with rustls | `X25519MLKEM768` preferred ([#1711]) |
| Public ingress through the gateway | TLS termination | TLS 1.3 with `X25519MLKEM768` when the client supports it ([#1712]). `dstack_gateway_tls_handshakes_total{kx}` counts the rest ([#1713]) |
| Gateway to CVM tunnel | WireGuard | Optional pre-shared key delivered over RA-TLS ([#1714]) |
| Sealed environment variables | HPKE | Version 2 envelope uses X-Wing ([#1717], clients in [#1718]) |
| Disk sealing key from the local key provider | Sealed box through the host | HPKE X-Wing when both ends support it ([#1716]) |
| Legacy encrypted environment variables | X25519 + AES-256-GCM | Classical. Superseded by sealed env v2 |
| `dstack-util encrypt` chunked format | HPKE | Header version 1 uses X-Wing ([#1717]) |
| CPU to GPU traffic on confidential GPUs | NVIDIA SPDM session | Classical key exchange. Follows NVIDIA and DMTF ([#1739]) |
| SSH into dev images | OpenSSH 10 (Debian trixie) | `mlkem768x25519-sha256` by default |
| Disk encryption, AEAD payloads | AES-256 | Not affected |

TLS 1.2 cannot carry ML-KEM. The gateway still accepts TLS 1.2 for old clients,
and those connections remain classical.

## Authentication

| Key | Algorithm | Plan |
|---|---|---|
| Application signing keys (`GetKey` v1) | secp256k1, Ed25519 | ML-DSA-65 and ML-DSA-87 available ([#1715]) |
| Guest agent API tokens | Ed25519 JWT | Switch to ML-DSA together with the roots below ([#1735]) |
| Gateway WireGuard key proof | HMAC keyed by X25519 | Proves key possession at registration. Replaced with the tunnel keys |
| KMS root CA and RA-TLS certificates | ECDSA P-256 | Move to ML-DSA through a new KMS root epoch once rustls, webpki and rcgen support ML-DSA without unstable features |
| KMS signature chain, on-chain governance | secp256k1 | Bound to Ethereum. Changes when the chain offers a post-quantum signature scheme |
| Public ingress certificates | ECDSA from the ACME CA | Follows the Web PKI. Let's Encrypt does not issue post-quantum certificates yet |
| TEE attestation (TDX, SEV-SNP, Nitro, TPM, NVIDIA GPUs) | Vendor ECDSA roots | Follows the hardware vendors |

A forged signature only matters if it is accepted while a quantum computer
exists, and the TEE attestation roots at the bottom of this table are the
weakest link: anyone who can forge a vendor-signed quote can impersonate a CVM
regardless of the keys above it. dstack therefore migrates its own signing keys,
such as the API token issuers, together with the roots rather than ahead of
them.

The KMS root epoch mechanism ([application key epochs](../app-key-epochs.md))
is the path for replacing the root CA, because it already rotates every key that
depends on the root.

## CNSA 2.0

CNSA 2.0 requires ML-KEM-1024 and ML-DSA-87 for national security systems.
The defaults above use ML-KEM-768, which is what browsers and TLS libraries
deploy. rustls with aws-lc-rs also offers pure `MLKEM1024`, and the v1 key API
serves ML-DSA-87, so a CNSA-only profile can be built from the same pieces when
a deployment needs one.

[#1711]: https://github.com/Dstack-TEE/dstack/pull/1711
[#1712]: https://github.com/Dstack-TEE/dstack/pull/1712
[#1713]: https://github.com/Dstack-TEE/dstack/pull/1713
[#1714]: https://github.com/Dstack-TEE/dstack/pull/1714
[#1715]: https://github.com/Dstack-TEE/dstack/pull/1715
[#1716]: https://github.com/Dstack-TEE/dstack/pull/1716
[#1717]: https://github.com/Dstack-TEE/dstack/pull/1717
[#1718]: https://github.com/Dstack-TEE/dstack/pull/1718
[#1735]: https://github.com/Dstack-TEE/dstack/issues/1735
[#1739]: https://github.com/Dstack-TEE/dstack/issues/1739
