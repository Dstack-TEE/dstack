// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! Post-quantum sealing-key transport between a TDX guest and the local key
//! provider.
//!
//! The sealing key crosses the untrusted host, which can record it. The legacy
//! libsodium sealed box relies on X25519 alone, so a future quantum adversary
//! could open a recorded box. This module seals the key with HPKE (RFC 9180,
//! base mode) using the X-Wing hybrid KEM (ML-KEM-768 + X25519), HKDF-SHA256
//! and AES-256-GCM.
//!
//! The 1216-byte X-Wing public key does not fit in TDX report data, so the
//! guest binds it by hash: `report_data[32..64] = public_key_binding(pk)`,
//! while `report_data[..32]` keeps the legacy X25519 key for old providers.
//! The provider commits to the response format in its own SGX quote with
//! `report_data[32..64] = response_binding(enc)`; old providers leave it zero.

use hpke::{
    aead::AesGcm256, kdf::HkdfSha256, kem::XWing, Deserializable, HpkeError, Kem as _, OpModeR,
    OpModeS, Serializable,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The `kem` value of a response sealed with HPKE X-Wing. An empty value
/// means the legacy libsodium sealed box.
pub const KEM_XWING: &str = "xwing";

/// Size of an X-Wing public key.
pub const XWING_PUBLIC_KEY_SIZE: usize = 1216;

/// Size of an X-Wing encapsulated key.
pub const XWING_ENC_SIZE: usize = 1120;

const HPKE_INFO: &[u8] = b"dstack-sealing-key-v1";
const PUBLIC_KEY_BINDING_PREFIX: &[u8] = b"dstack-sealing-key-v1/xwing-public-key:";
const RESPONSE_BINDING_PREFIX: &[u8] = b"dstack-sealing-key-v1/xwing-response:";

type XWingPrivateKey = <XWing as hpke::Kem>::PrivateKey;
type XWingPublicKey = <XWing as hpke::Kem>::PublicKey;
type XWingEnc = <XWing as hpke::Kem>::EncappedKey;

/// The value a guest places in `report_data[32..64]` to bind its X-Wing
/// public key to the TDX quote.
pub fn public_key_binding(public_key: &[u8]) -> [u8; 32] {
    tagged_sha256(PUBLIC_KEY_BINDING_PREFIX, public_key)
}

/// The value the provider places in its SGX quote's `report_data[32..64]`
/// when it answers with HPKE X-Wing.
pub fn response_binding(enc: &[u8]) -> [u8; 32] {
    tagged_sha256(RESPONSE_BINDING_PREFIX, enc)
}

fn tagged_sha256(prefix: &[u8], data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(prefix);
    hasher.update(data);
    hasher.finalize().into()
}

/// A guest's ephemeral X-Wing key pair for one sealing-key request.
pub struct XWingKeyPair {
    private_key: XWingPrivateKey,
    public_key: Vec<u8>,
}

impl XWingKeyPair {
    pub fn generate() -> Self {
        let (private_key, public_key) = XWing::gen_keypair();
        Self {
            private_key,
            public_key: public_key.to_bytes().to_vec(),
        }
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Open a key the provider sealed with [`seal`].
    pub fn open(&self, enc: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
        let enc = XWingEnc::from_bytes(enc)?;
        hpke::single_shot_open::<AesGcm256, HkdfSha256, XWing>(
            &OpModeR::Base,
            &self.private_key,
            &enc,
            HPKE_INFO,
            ciphertext,
            &[],
        )
        .map(Zeroizing::new)
    }
}

/// Seal `plaintext` to an X-Wing public key, returning `(enc, ciphertext)`.
pub fn seal(public_key: &[u8], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), HpkeError> {
    let public_key = XWingPublicKey::from_bytes(public_key)?;
    let (enc, ciphertext) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, XWing>(
        &OpModeS::Base,
        &public_key,
        HPKE_INFO,
        plaintext,
        &[],
    )?;
    Ok((enc.to_bytes().to_vec(), ciphertext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_key_round_trips() {
        let keys = XWingKeyPair::generate();
        assert_eq!(keys.public_key().len(), XWING_PUBLIC_KEY_SIZE);
        let (enc, ciphertext) = seal(keys.public_key(), b"sealing key").unwrap();
        assert_eq!(enc.len(), XWING_ENC_SIZE);
        assert_eq!(*keys.open(&enc, &ciphertext).unwrap(), b"sealing key");
    }

    #[test]
    fn other_key_pair_cannot_open() {
        let keys = XWingKeyPair::generate();
        let (enc, ciphertext) = seal(keys.public_key(), b"sealing key").unwrap();
        assert!(XWingKeyPair::generate().open(&enc, &ciphertext).is_err());
    }

    #[test]
    fn bindings_are_domain_separated() {
        let data = [7_u8; 32];
        assert_ne!(public_key_binding(&data), response_binding(&data));
        assert_ne!(
            public_key_binding(&data),
            <[u8; 32]>::from(Sha256::digest(data))
        );
    }
}
