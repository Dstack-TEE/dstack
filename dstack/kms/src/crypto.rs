// SPDX-FileCopyrightText: © 2024-2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use anyhow::{anyhow, Context, Result};
use k256::{ecdsa::SigningKey, elliptic_curve::hash2curve::FromOkm};
use p256::elliptic_curve::{array::Array, consts::U48, ops::Reduce, NonZeroScalar};
use rand::RngCore;

use ra_tls::api_v1::{push_length_prefixed, sign_recoverable_keccak256};
use ra_tls::kdf;
use ra_tls::rcgen::KeyPair;

pub(crate) fn app_epoch_context(epoch: u32) -> Vec<u8> {
    if epoch == 0 {
        Vec::new()
    } else {
        [b"app-epoch-v1:".as_slice(), &epoch.to_be_bytes()].concat()
    }
}

/// The X-Wing public key of a SealedEnv v2 receiver, whose private key is
/// the 32-byte `sealed_env_xwing_key` used as the X-Wing seed.
pub(crate) fn sealed_env_xwing_public_key(secret: &[u8; 32]) -> Result<Vec<u8>> {
    use hpke::{kem::XWing, Deserializable, Kem, Serializable};
    let secret = <XWing as Kem>::PrivateKey::from_bytes(secret)
        .ok()
        .context("invalid sealed env key")?;
    Ok(XWing::sk_to_pk(&secret).to_bytes().to_vec())
}

pub(crate) fn derive_k256_key(
    parent_key: &SigningKey,
    app_id: &[u8],
    app_epoch: u32,
) -> Result<(SigningKey, Vec<u8>)> {
    let epoch_context = app_epoch_context(app_epoch);
    let context_data = [app_id, b"app-key", epoch_context.as_slice()];
    let derived_key_bytes: [u8; 32] = kdf::derive_key(&parent_key.to_bytes(), &context_data, 32)?
        .try_into()
        .ok()
        .context("Invalid derived key len")?;
    let derived_signing_key = SigningKey::from_bytes(&derived_key_bytes.into())?;
    let signature = sign_app_k256_key(parent_key, app_id, app_epoch, &derived_signing_key)?;
    Ok((derived_signing_key, signature))
}

/// The root k256 key's signature over an app k256 key, the first link of the
/// deprecated signature chain.
pub(crate) fn sign_app_k256_key(
    parent_key: &SigningKey,
    app_id: &[u8],
    app_epoch: u32,
    app_key: &SigningKey,
) -> Result<Vec<u8>> {
    let pubkey = app_key.verifying_key();
    if app_epoch == 0 {
        sign_message(
            parent_key,
            b"dstack-kms-issued",
            app_id,
            &pubkey.to_sec1_bytes(),
        )
    } else {
        sign_message(
            parent_key,
            b"dstack-kms-issued-v2",
            app_id,
            &[app_epoch.to_be_bytes().as_slice(), &pubkey.to_sec1_bytes()].concat(),
        )
    }
}

/// HKDF salt of key format v2.
const KDF_V2_SALT: &[u8] = b"dstack-kms-v2";

/// HKDF-SHA256 under [`KDF_V2_SALT`] with `info = LP(label) || LP(field)...`.
fn derive_v2<const N: usize>(secret: &[u8], label: &str, fields: &[&[u8]]) -> Result<[u8; N]> {
    let mut info = Vec::new();
    for field in [label.as_bytes()].iter().chain(fields) {
        push_length_prefixed(&mut info, field)?;
    }
    kdf::derive_key_with_salt(KDF_V2_SALT, secret, &[&info], N)
        .ok()
        .and_then(|okm| okm.try_into().ok())
        .ok_or_else(|| anyhow!("failed to derive {label}"))
}

/// A P-256 key from 48 bytes reduced modulo the group order (as in RFC 9380
/// section 5.2).
fn p256_key(okm: [u8; 48]) -> Result<KeyPair> {
    let scalar = <p256::Scalar as Reduce<Array<u8, U48>>>::reduce(&okm.into());
    let scalar = Option::<NonZeroScalar<p256::NistP256>>::from(NonZeroScalar::new(scalar))
        .context("derived a zero P-256 scalar")?;
    kdf::p256_key_pair(&scalar.into())
}

/// A secp256k1 key from 48 bytes reduced modulo the group order.
fn k256_key(okm: [u8; 48]) -> Result<SigningKey> {
    let scalar = <k256::Scalar as FromOkm>::from_okm(&okm.into());
    let scalar = Option::<k256::NonZeroScalar>::from(k256::NonZeroScalar::new(scalar))
        .context("derived a zero secp256k1 scalar")?;
    Ok(scalar.into())
}

/// The root of a key format v2 epoch.
///
/// The seed has no public key, and every key that has one is a leaf: the root
/// CA and k256 keys are derived from the seed and app keys from a per-app seed
/// beside them. Recovering a private key from its public key, as a quantum
/// computer could, therefore yields no other key. In v1 every app key is
/// derived from the root CA and k256 private keys, whose public keys are
/// published.
#[derive(Clone)]
pub(crate) struct RootSeed([u8; 32]);

impl RootSeed {
    pub(crate) fn generate() -> Self {
        let mut seed = [0; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        Self(seed)
    }

    pub(crate) fn from_slice(seed: &[u8]) -> Result<Self> {
        Ok(Self(
            seed.try_into().context("the root seed must be 32 bytes")?,
        ))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn ca_key(&self) -> Result<KeyPair> {
        p256_key(derive_v2(&self.0, "root-ca", &[])?)
    }

    pub(crate) fn k256_key(&self) -> Result<SigningKey> {
        k256_key(derive_v2(&self.0, "root-k256", &[])?)
    }

    pub(crate) fn app(&self, app_id: &[u8], app_epoch: u32) -> Result<AppSeed> {
        derive_v2(&self.0, "app", &[app_id, &app_epoch.to_be_bytes()]).map(AppSeed)
    }
}

/// The root of one app epoch's keys under a [`RootSeed`]. Never leaves KMS.
pub(crate) struct AppSeed([u8; 32]);

impl AppSeed {
    pub(crate) fn disk_crypt_key(&self, instance_id: &[u8]) -> Result<[u8; 32]> {
        derive_v2(&self.0, "disk-crypt", &[instance_id])
    }

    pub(crate) fn env_crypt_key(&self) -> Result<[u8; 32]> {
        derive_v2(&self.0, "env-crypt", &[])
    }

    pub(crate) fn sealed_env_key(&self) -> Result<[u8; 32]> {
        derive_v2(&self.0, "sealed-env", &[])
    }

    pub(crate) fn sealed_env_xwing_key(&self) -> Result<[u8; 32]> {
        derive_v2(&self.0, "sealed-env-xwing", &[])
    }

    pub(crate) fn ca_key(&self) -> Result<KeyPair> {
        p256_key(derive_v2(&self.0, "app-ca", &[])?)
    }

    pub(crate) fn k256_key(&self) -> Result<SigningKey> {
        k256_key(derive_v2(&self.0, "app-k256", &[])?)
    }

    /// The root of every key the guest derives.
    pub(crate) fn guest_seed(&self) -> Result<[u8; 32]> {
        derive_v2(&self.0, "app-key-seed", &[])
    }
}

pub(crate) fn sign_message(
    key: &SigningKey,
    prefix: &[u8],
    appid: &[u8],
    message: &[u8],
) -> Result<Vec<u8>> {
    // Same 65-byte `r || s || v` envelope every dstack chain link uses; the
    // preimage is what differs between them.
    sign_recoverable_keccak256(key, &[prefix, b":", appid, message].concat())
}

/// Sign a message with a timestamp to prevent replay attacks.
/// The signature covers: prefix + ":" + appid + timestamp_be_bytes + message
pub(crate) fn sign_message_with_timestamp(
    key: &SigningKey,
    prefix: &[u8],
    appid: &[u8],
    timestamp: u64,
    message: &[u8],
) -> Result<Vec<u8>> {
    let timestamp_bytes = timestamp.to_be_bytes();
    sign_recoverable_keccak256(
        key,
        &[prefix, b":", appid, &timestamp_bytes[..], message].concat(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::{Digest as _, Keccak256};

    /// The pre-refactor envelope, reproduced verbatim from the implementation
    /// that shipped before `sign_message` moved onto the shared helper.
    ///
    /// Kept as executable code rather than prose so the compatibility claim is
    /// checked on every run: whatever KMS sends to already-deployed CVMs was
    /// produced by exactly this, and a divergence here is a divergence in
    /// issued app keys and their signatures.
    fn legacy_sign_message(
        key: &SigningKey,
        prefix: &[u8],
        appid: &[u8],
        message: &[u8],
    ) -> Vec<u8> {
        let digest = Keccak256::new_with_prefix([prefix, b":", appid, message].concat());
        let (signature, recid) = key.sign_digest_recoverable(digest).unwrap();
        let mut signature_bytes = signature.to_vec();
        signature_bytes.push(recid.to_byte());
        signature_bytes
    }

    /// The pre-refactor timestamped envelope, likewise verbatim.
    fn legacy_sign_message_with_timestamp(
        key: &SigningKey,
        prefix: &[u8],
        appid: &[u8],
        timestamp: u64,
        message: &[u8],
    ) -> Vec<u8> {
        let timestamp_bytes = timestamp.to_be_bytes();
        let digest = Keccak256::new_with_prefix(
            [prefix, b":", appid, &timestamp_bytes[..], message].concat(),
        );
        let (signature, recid) = key.sign_digest_recoverable(digest).unwrap();
        let mut signature_bytes = signature.to_vec();
        signature_bytes.push(recid.to_byte());
        signature_bytes
    }

    /// Moving `sign_message` onto `ra_tls::api_v1::sign_recoverable_keccak256`
    /// must not change one byte KMS sends to an already-deployed CVM.
    ///
    /// ECDSA here is deterministic (RFC 6979), so this is an exact comparison
    /// rather than a signature check. The cases below are the two shapes KMS
    /// actually signs; broader coverage of the KMS surface belongs to the
    /// test-infrastructure effort in PR #841, not here.
    #[test]
    fn the_shared_envelope_matches_the_pre_refactor_bytes() {
        let key = SigningKey::from_slice(&[7_u8; 32]).unwrap();
        let cases: [(&[u8], &[u8], &[u8]); 4] = [
            (b"dstack-kms-issued", b"app-a", &[0x42_u8; 33]),
            (b"dstack-kms-issued", b"", &[]),
            (b"dstack-env-encrypt-pubkey", b"app-b", &[0x01_u8; 32]),
            (b"x", b"\x00\xff", &[0xde, 0xad, 0xbe, 0xef]),
        ];
        for (prefix, appid, message) in cases {
            assert_eq!(
                sign_message(&key, prefix, appid, message).unwrap(),
                legacy_sign_message(&key, prefix, appid, message),
                "envelope changed for prefix {prefix:?}"
            );
        }

        for timestamp in [0_u64, 1, 1_786_194_000, u64::MAX] {
            assert_eq!(
                sign_message_with_timestamp(&key, b"p", b"app", timestamp, b"msg").unwrap(),
                legacy_sign_message_with_timestamp(&key, b"p", b"app", timestamp, b"msg"),
                "timestamped envelope changed at {timestamp}"
            );
        }
    }

    /// Golden bytes, so the reference implementation above cannot drift along
    /// with the real one and hide a change.
    ///
    /// Captured from the pre-refactor code. Do not update these to match new
    /// output -- a mismatch means KMS would issue different key signatures than
    /// the ones deployed CVMs already hold.
    #[test]
    fn issued_app_key_signatures_match_their_golden_vectors() {
        let root = SigningKey::from_slice(&[7_u8; 32]).unwrap();
        let (derived, signature) = derive_k256_key(&root, b"app-a", 0).unwrap();

        assert_eq!(
            hex::encode(derived.to_bytes()),
            "ed0fd39ce7c26a185f396945168972807b2f77820f14ee4bda9e1f46e8b4596d",
            "the issued app key changed"
        );
        assert_eq!(
            hex::encode(&signature),
            "e12a5f4567f6d9f80b01944dea333bbed5b418347f4260ed95e9ee198a03014e1716a40d2ed6cd367e335b33e231510aa98216e62b631f2b75c181c2f989656800",
            "the issued app key signature changed"
        );
        // ...and it is still what the pre-refactor envelope produces.
        assert_eq!(
            signature,
            legacy_sign_message(
                &root,
                b"dstack-kms-issued",
                b"app-a",
                &derived.verifying_key().to_sec1_bytes()
            )
        );
    }

    #[test]
    fn environment_public_key_signatures_bind_domain_app_key_and_timestamp() {
        let key = SigningKey::from_slice(&[7_u8; 32]).unwrap();
        let prefix = b"dstack-env-encrypt-pubkey";
        let app_id = b"app-a";
        let timestamp = 1_786_194_000;
        let public_key = [0x42_u8; 32];
        let baseline =
            sign_message_with_timestamp(&key, prefix, app_id, timestamp, &public_key).unwrap();

        assert_eq!(baseline.len(), 65);
        assert_eq!(
            baseline,
            sign_message_with_timestamp(&key, prefix, app_id, timestamp, &public_key).unwrap()
        );
        assert_ne!(
            baseline,
            sign_message_with_timestamp(&key, b"other-domain", app_id, timestamp, &public_key)
                .unwrap()
        );
        assert_ne!(
            baseline,
            sign_message_with_timestamp(&key, prefix, b"app-b", timestamp, &public_key).unwrap()
        );
        assert_ne!(
            baseline,
            sign_message_with_timestamp(&key, prefix, app_id, timestamp + 1, &public_key).unwrap()
        );
        assert_ne!(
            baseline,
            sign_message_with_timestamp(&key, prefix, app_id, timestamp, &[0x43_u8; 32]).unwrap()
        );
    }

    /// Golden vectors of key format v2. Do not update these to match new
    /// output: every v2 key already issued would change.
    #[test]
    fn key_format_v2_matches_its_golden_vectors() {
        let root = RootSeed([7; 32]);
        let app = root.app(b"app-a", 1).unwrap();
        let vectors = [
            hex::encode(root.ca_key().unwrap().public_key_raw()),
            hex::encode(root.k256_key().unwrap().verifying_key().to_sec1_bytes()),
            hex::encode(app.disk_crypt_key(b"instance").unwrap()),
            hex::encode(app.env_crypt_key().unwrap()),
            hex::encode(app.sealed_env_key().unwrap()),
            hex::encode(app.sealed_env_xwing_key().unwrap()),
            hex::encode(app.ca_key().unwrap().public_key_raw()),
            hex::encode(app.k256_key().unwrap().verifying_key().to_sec1_bytes()),
            hex::encode(app.guest_seed().unwrap()),
        ];
        assert_eq!(
            vectors,
            [
                "04fb4da07500e24f9bb395b55159cf0b0eb62d134a8421979d153c096bd57bb2c80712f3ad8389c6b42830decb6e7699f6461448cbcce26615a22125a243bfca01",
                "02fd3e145739c6d994a99e79ce95bd8770bc24d4fc53111853f11f06cab7cb57da",
                "72d682a1c28ef703693438d81acd521d62210ffbc3faf6df853a3c7048c9d7b1",
                "589216910f5fc9fb9817867a48f6f72e97a09327f55a011370c4c711050a50dd",
                "9dc7543dc657873f2972c503cb4a254498b345816d0ae4376e491fc09c57f0dc",
                "8e26443c2fd7127035ef5b1662e7f82640d3486b60209fee47cf0313175f1889",
                "046b3b281fc5849fe8210501c7d4b71263bd9da1ba0bbb7c4838c5f133a5237c0788045d11563fb14879f78454651d7084480caffe60621be5ba859db1c13515b3",
                "03b6f06f451403da6bff9b08771b7982cf7bbeb8905aedf4b38065e271b12f77ed",
                "413046d8e7b94af1d68727bb8bb727831c9cd78e98916990ad1fb6c7bb4b848d",
            ]
        );
    }
}
