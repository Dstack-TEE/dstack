// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! HPKE encryption for the versioned `.sealed-env` envelope.

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use hpke::{
    aead::AesGcm256,
    kdf::HkdfSha256,
    kem::{X25519HkdfSha256, XWing},
    Deserializable, Kem, OpModeS, Serializable,
};
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use serde_json::json;
use sha3::{Digest, Keccak256};

/// A KMS-signed sealed environment public key, before trust verification.
#[derive(Debug, Clone)]
pub struct SealedEnvPublicKey {
    /// X25519 public key.
    pub public_key: [u8; 32],
    /// KMS root epoch that signed the key.
    pub root_epoch: u32,
    /// Application key epoch, zero for legacy keys.
    pub app_epoch: u32,
    /// Signing time in seconds since the Unix epoch.
    pub timestamp: u64,
    /// Recoverable secp256k1 signature: r || s || recovery ID (0..=3).
    pub signature: [u8; 65],
}

/// Size of an X-Wing public key.
pub const XWING_PUBLIC_KEY_SIZE: usize = 1216;

/// A KMS-signed X-Wing sealed environment public key (`xwing_public_key` and
/// `xwing_signature`), before trust verification.
#[derive(Debug, Clone)]
pub struct SealedEnvPublicKeyV2 {
    /// X-Wing (ML-KEM-768 + X25519) public key.
    pub public_key: [u8; XWING_PUBLIC_KEY_SIZE],
    /// KMS root epoch that signed the key.
    pub root_epoch: u32,
    /// Application key epoch, zero for legacy keys.
    pub app_epoch: u32,
    /// Signing time in seconds since the Unix epoch.
    pub timestamp: u64,
    /// Recoverable secp256k1 signature: r || s || recovery ID (0..=3).
    pub signature: [u8; 65],
}

/// The fields both key versions sign.
struct SignedKey<'a> {
    prefix: &'static [u8],
    public_key: &'a [u8],
    root_epoch: u32,
    app_epoch: u32,
    timestamp: u64,
    signature: &'a [u8; 65],
}

impl<'a> From<&'a SealedEnvPublicKey> for SignedKey<'a> {
    fn from(key: &'a SealedEnvPublicKey) -> Self {
        SignedKey {
            prefix: b"dstack-sealed-env-pubkey-v1:",
            public_key: &key.public_key,
            root_epoch: key.root_epoch,
            app_epoch: key.app_epoch,
            timestamp: key.timestamp,
            signature: &key.signature,
        }
    }
}

impl<'a> From<&'a SealedEnvPublicKeyV2> for SignedKey<'a> {
    fn from(key: &'a SealedEnvPublicKeyV2) -> Self {
        SignedKey {
            prefix: b"dstack-sealed-env-pubkey-v2:",
            public_key: &key.public_key,
            root_epoch: key.root_epoch,
            app_epoch: key.app_epoch,
            timestamp: key.timestamp,
            signature: &key.signature,
        }
    }
}

impl SignedKey<'_> {
    fn recover(&self, app_id: &[u8; 20]) -> Result<VerifyingKey> {
        let digest: [u8; 32] = Keccak256::new()
            .chain_update(self.prefix)
            .chain_update(app_id)
            .chain_update(self.root_epoch.to_be_bytes())
            .chain_update(self.app_epoch.to_be_bytes())
            .chain_update(self.public_key)
            .chain_update(self.timestamp.to_be_bytes())
            .finalize()
            .into();
        let signature = Signature::from_slice(&self.signature[..64])
            .context("invalid sealed env public key signature")?;
        let recovery_id = RecoveryId::from_byte(self.signature[64])
            .context("invalid sealed env public key recovery ID")?;
        VerifyingKey::recover_from_prehash(&digest, &signature, recovery_id)
            .context("failed to recover sealed env public key signer")
    }

    fn verify(
        &self,
        app_id: &[u8; 20],
        expected_epoch: u32,
        expected_app_epoch: u32,
        trusted_signer: &VerifyingKey,
        now: u64,
    ) -> Result<()> {
        if self.app_epoch != expected_app_epoch {
            bail!("sealed env public key app epoch mismatch");
        }
        if self.root_epoch != expected_epoch {
            bail!("sealed env public key root epoch mismatch");
        }
        if now.saturating_sub(self.timestamp) > 300 || self.timestamp.saturating_sub(now) > 60 {
            bail!("sealed env public key timestamp outside allowed window");
        }
        if self.recover(app_id)? != *trusted_signer {
            bail!("sealed env public key signer mismatch");
        }
        Ok(())
    }
}

/// Recover the signer of a sealed environment public key.
///
/// Recovery alone does not establish trust or freshness; use
/// [`verify_sealed_env_public_key`] before encrypting secrets.
pub fn recover_sealed_env_public_key(
    app_id: &[u8; 20],
    key: &SealedEnvPublicKey,
) -> Result<VerifyingKey> {
    SignedKey::from(key).recover(app_id)
}

/// Verify the app binding, expected epochs, trusted epoch signer, and freshness.
///
/// `trusted_signer` must be the authenticated secp256k1 root public key for
/// `expected_epoch`. `now` is trusted Unix time in seconds. Accepts keys at most
/// 300 seconds old or 60 seconds ahead of `now`.
pub fn verify_sealed_env_public_key(
    app_id: &[u8; 20],
    key: &SealedEnvPublicKey,
    expected_epoch: u32,
    expected_app_epoch: u32,
    trusted_signer: &VerifyingKey,
    now: u64,
) -> Result<()> {
    SignedKey::from(key).verify(
        app_id,
        expected_epoch,
        expected_app_epoch,
        trusted_signer,
        now,
    )
}

/// Recover the signer of an X-Wing sealed environment public key.
///
/// Recovery alone does not establish trust or freshness; use
/// [`verify_sealed_env_public_key_v2`] before encrypting secrets.
pub fn recover_sealed_env_public_key_v2(
    app_id: &[u8; 20],
    key: &SealedEnvPublicKeyV2,
) -> Result<VerifyingKey> {
    SignedKey::from(key).recover(app_id)
}

/// [`verify_sealed_env_public_key`] for an X-Wing key, before [`seal_env_v2`].
pub fn verify_sealed_env_public_key_v2(
    app_id: &[u8; 20],
    key: &SealedEnvPublicKeyV2,
    expected_epoch: u32,
    expected_app_epoch: u32,
    trusted_signer: &VerifyingKey,
    now: u64,
) -> Result<()> {
    SignedKey::from(key).verify(
        app_id,
        expected_epoch,
        expected_app_epoch,
        trusted_signer,
        now,
    )
}

/// Seal environment key/value pairs to a trusted 32-byte X25519 public key.
///
/// The caller must authenticate the public key and its epochs before calling,
/// and pass the epochs the key was issued for: the guest decrypts with the key
/// of the epochs the envelope names. Returns a version-1 JSON envelope using
/// RFC 9180 base mode with X25519/HKDF-SHA256/AES-256-GCM and standard Base64
/// encoding.
pub fn seal_env<K: AsRef<str>, V: AsRef<str>>(
    envs: &[(K, V)],
    public_key: &[u8],
    root_epoch: u32,
    app_epoch: u32,
) -> Result<String> {
    seal::<X25519HkdfSha256, _, _>(1, envs, public_key, root_epoch, app_epoch)
}

/// Seal environment key/value pairs to a trusted 1216-byte X-Wing public key.
///
/// Like [`seal_env`], but returns a version-2 envelope whose KEM is the
/// post-quantum hybrid X-Wing (ML-KEM-768 + X25519). Authenticate the key with
/// [`verify_sealed_env_public_key_v2`] first.
pub fn seal_env_v2<K: AsRef<str>, V: AsRef<str>>(
    envs: &[(K, V)],
    public_key: &[u8],
    root_epoch: u32,
    app_epoch: u32,
) -> Result<String> {
    seal::<XWing, _, _>(2, envs, public_key, root_epoch, app_epoch)
}

fn seal<M: Kem, K: AsRef<str>, V: AsRef<str>>(
    version: u32,
    envs: &[(K, V)],
    public_key: &[u8],
    root_epoch: u32,
    app_epoch: u32,
) -> Result<String> {
    let public_key = M::PublicKey::from_bytes(public_key)
        .map_err(|_| anyhow!("invalid sealed env public key"))?;
    let envs: Vec<_> = envs
        .iter()
        .map(|(key, value)| json!({ "key": key.as_ref(), "value": value.as_ref() }))
        .collect();
    let plaintext = serde_json::to_vec(&json!({ "env": envs }))?;
    let info = format!("dstack-sealed-env-v{version}:{root_epoch}:{app_epoch}");
    let (enc, ciphertext) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, M>(
        &OpModeS::Base,
        &public_key,
        info.as_bytes(),
        &plaintext,
        &[],
    )
    .map_err(|err| anyhow!("sealed env encryption failed: {err}"))?;
    let envelope = json!({
        "version": version,
        "app_epoch": app_epoch,
        "root_epoch": root_epoch,
        "enc": STANDARD.encode(enc.to_bytes()),
        "ciphertext": STANDARD.encode(ciphertext),
    });
    Ok(serde_json::to_string(&envelope)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpke::OpModeR;

    #[test]
    fn hpke_roundtrip_binds_epoch() {
        let (secret, public) = X25519HkdfSha256::derive_keypair(&[42; 32]);
        let envs = [
            ("TOKEN", "test-value"),
            ("UNICODE", "你好\n\""),
            ("EMPTY", ""),
        ];
        for epoch in [0, 42, u32::MAX] {
            let sealed = seal_env(&envs, &public.to_bytes(), epoch, 0).unwrap();
            let envelope: serde_json::Value = serde_json::from_str(&sealed).unwrap();
            assert_eq!(envelope.as_object().unwrap().len(), 5);
            assert_eq!(envelope["version"], 1);
            assert_eq!(envelope["root_epoch"], epoch);
            let enc = STANDARD.decode(envelope["enc"].as_str().unwrap()).unwrap();
            assert_eq!(enc.len(), 32);
            let enc = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&enc).unwrap();
            let ciphertext = STANDARD
                .decode(envelope["ciphertext"].as_str().unwrap())
                .unwrap();
            let open = |info: &str| {
                hpke::single_shot_open::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
                    &OpModeR::Base,
                    &secret,
                    &enc,
                    info.as_bytes(),
                    &ciphertext,
                    &[],
                )
            };
            let plaintext = open(&format!("dstack-sealed-env-v1:{epoch}:0")).unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&plaintext).unwrap(),
                json!({ "env": [
                    { "key": "TOKEN", "value": "test-value" },
                    { "key": "UNICODE", "value": "你好\n\"" },
                    { "key": "EMPTY", "value": "" },
                ] })
            );
            assert!(open(&format!("dstack-sealed-env-v1:{}:0", epoch.wrapping_add(1))).is_err());
        }
    }

    #[test]
    fn verifies_public_key_binding_signer_and_freshness() {
        use k256::ecdsa::SigningKey;
        let signer = SigningKey::from_slice(&[7; 32]).unwrap();
        let other_signer = SigningKey::from_slice(&[8; 32]).unwrap();
        let app_id = [9; 20];
        let mut key = SealedEnvPublicKey {
            app_epoch: 0,
            public_key: [10; 32],
            root_epoch: 42,
            timestamp: 1_000,
            signature: [0; 65],
        };
        // Construct the wire claim independently of the production digest helper.
        let mut claim = b"dstack-sealed-env-pubkey-v1:".to_vec();
        claim.extend_from_slice(&app_id);
        claim.extend_from_slice(&42u32.to_be_bytes());
        claim.extend_from_slice(&0u32.to_be_bytes());
        claim.extend_from_slice(&[10; 32]);
        claim.extend_from_slice(&1_000u64.to_be_bytes());
        let digest = Keccak256::digest(claim);
        let (signature, recovery_id) = signer.sign_prehash_recoverable(&digest).unwrap();
        key.signature[..64].copy_from_slice(&signature.to_bytes());
        key.signature[64] = recovery_id.to_byte();
        assert_eq!(
            recover_sealed_env_public_key(&app_id, &key).unwrap(),
            *signer.verifying_key()
        );
        for now in [940, 1_000, 1_300] {
            verify_sealed_env_public_key(&app_id, &key, 42, 0, signer.verifying_key(), now)
                .unwrap();
        }
        for now in [939, 1_301, u64::MAX] {
            assert!(verify_sealed_env_public_key(
                &app_id,
                &key,
                42,
                0,
                signer.verifying_key(),
                now
            )
            .is_err());
        }
        assert!(
            verify_sealed_env_public_key(&app_id, &key, 41, 0, signer.verifying_key(), 1_000)
                .is_err()
        );
        assert!(verify_sealed_env_public_key(
            &app_id,
            &key,
            42,
            0,
            other_signer.verifying_key(),
            1_000
        )
        .is_err());
        assert!(
            verify_sealed_env_public_key(&[8; 20], &key, 42, 0, signer.verifying_key(), 1_000)
                .is_err()
        );
        for field in 0..4 {
            let mut modified = key.clone();
            match field {
                0 => modified.public_key[0] ^= 1,
                1 => modified.timestamp += 1,
                2 => modified.signature[0] ^= 1,
                _ => modified.root_epoch += 1,
            }
            assert!(verify_sealed_env_public_key(
                &app_id,
                &modified,
                modified.root_epoch,
                0,
                signer.verifying_key(),
                1_000
            )
            .is_err());
        }
        key.signature[64] = 255;
        assert!(recover_sealed_env_public_key(&app_id, &key).is_err());
    }

    #[test]
    fn app_epoch_signature_cannot_be_relabelled() {
        use k256::ecdsa::SigningKey;
        let signer = SigningKey::from_slice(&[7; 32]).unwrap();
        let app_id = [9; 20];
        let mut key = SealedEnvPublicKey {
            app_epoch: 2,
            public_key: [10; 32],
            root_epoch: 42,
            timestamp: 1_000,
            signature: [0; 65],
        };
        let mut claim = b"dstack-sealed-env-pubkey-v1:".to_vec();
        claim.extend_from_slice(&app_id);
        claim.extend_from_slice(&42u32.to_be_bytes());
        claim.extend_from_slice(&2u32.to_be_bytes());
        claim.extend_from_slice(&key.public_key);
        claim.extend_from_slice(&key.timestamp.to_be_bytes());
        let (signature, recovery_id) = signer
            .sign_prehash_recoverable(&Keccak256::digest(claim))
            .unwrap();
        key.signature[..64].copy_from_slice(&signature.to_bytes());
        key.signature[64] = recovery_id.to_byte();
        verify_sealed_env_public_key(&app_id, &key, 42, 2, signer.verifying_key(), 1_000).unwrap();
        for app_epoch in [0, 1, 3] {
            key.app_epoch = app_epoch;
            assert!(verify_sealed_env_public_key(
                &app_id,
                &key,
                42,
                app_epoch,
                signer.verifying_key(),
                1_000
            )
            .is_err());
        }
    }

    #[test]
    fn seal_env_v2_roundtrip_binds_version_and_epochs() {
        let secret = <XWing as Kem>::PrivateKey::from_bytes(&[7; 32]).unwrap();
        let public = XWing::sk_to_pk(&secret).to_bytes();
        let sealed = seal_env_v2(&[("MESSAGE", "Hello 世界")], &public, 3, 2).unwrap();
        let envelope: serde_json::Value = serde_json::from_str(&sealed).unwrap();
        assert_eq!(envelope["version"], 2);
        assert_eq!(envelope["root_epoch"], 3);
        assert_eq!(envelope["app_epoch"], 2);
        let enc = STANDARD.decode(envelope["enc"].as_str().unwrap()).unwrap();
        assert_eq!(enc.len(), 1120);
        let enc = <XWing as Kem>::EncappedKey::from_bytes(&enc).unwrap();
        let ciphertext = STANDARD
            .decode(envelope["ciphertext"].as_str().unwrap())
            .unwrap();
        let open = |info: &str| {
            hpke::single_shot_open::<AesGcm256, HkdfSha256, XWing>(
                &OpModeR::Base,
                &secret,
                &enc,
                info.as_bytes(),
                &ciphertext,
                &[],
            )
        };
        let plaintext = open("dstack-sealed-env-v2:3:2").unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&plaintext).unwrap(),
            json!({ "env": [{ "key": "MESSAGE", "value": "Hello 世界" }] })
        );
        assert!(open("dstack-sealed-env-v1:3:2").is_err());
        assert!(open("dstack-sealed-env-v2:3:0").is_err());
        assert!(seal_env_v2(&[("KEY", "value")], &public[..32], 0, 0).is_err());
        assert!(seal_env(&[("KEY", "value")], &public, 0, 0).is_err());
    }

    #[test]
    fn verifies_xwing_public_key_signature_context() {
        use k256::ecdsa::SigningKey;
        let signer = SigningKey::from_slice(&[7; 32]).unwrap();
        let app_id = [9; 20];
        let sign = |prefix: &[u8], key: &mut SealedEnvPublicKeyV2| {
            let mut claim = prefix.to_vec();
            claim.extend_from_slice(&app_id);
            claim.extend_from_slice(&42u32.to_be_bytes());
            claim.extend_from_slice(&2u32.to_be_bytes());
            claim.extend_from_slice(&key.public_key);
            claim.extend_from_slice(&1_000u64.to_be_bytes());
            let (signature, recovery_id) = signer
                .sign_prehash_recoverable(&Keccak256::digest(claim))
                .unwrap();
            key.signature[..64].copy_from_slice(&signature.to_bytes());
            key.signature[64] = recovery_id.to_byte();
        };
        let mut key = SealedEnvPublicKeyV2 {
            public_key: [10; XWING_PUBLIC_KEY_SIZE],
            root_epoch: 42,
            app_epoch: 2,
            timestamp: 1_000,
            signature: [0; 65],
        };
        sign(b"dstack-sealed-env-pubkey-v2:", &mut key);
        let trusted = signer.verifying_key();
        verify_sealed_env_public_key_v2(&app_id, &key, 42, 2, trusted, 1_000).unwrap();
        assert!(verify_sealed_env_public_key_v2(&app_id, &key, 42, 2, trusted, 1_301).is_err());
        for field in 0..3 {
            let mut modified = key.clone();
            match field {
                0 => modified.public_key[0] ^= 1,
                1 => modified.root_epoch += 1,
                _ => modified.app_epoch += 1,
            }
            assert!(verify_sealed_env_public_key_v2(
                &app_id,
                &modified,
                modified.root_epoch,
                modified.app_epoch,
                trusted,
                1_000
            )
            .is_err());
        }
        sign(b"dstack-sealed-env-pubkey-historical-v2:", &mut key);
        assert!(verify_sealed_env_public_key_v2(&app_id, &key, 42, 2, trusted, 1_000).is_err());
    }

    #[test]
    fn rejects_invalid_public_keys() {
        for key in [vec![], vec![0; 31], vec![0; 32], vec![0; 33]] {
            assert!(seal_env(&[("KEY", "value")], &key, 0, 0).is_err());
        }
    }
}
