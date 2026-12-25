// SPDX-FileCopyrightText: © 2024 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use aes_gcm::{
    aead::{Aead, Nonce, Payload},
    Aes256Gcm, KeyInit,
};
use anyhow::{anyhow, ensure, Context, Result};
use binrw::{binrw, io::NoSeek, BinRead, BinWrite};
use std::io::{Cursor, Read, Write};
use x25519_dalek::{PublicKey, StaticSecret};

pub const STREAM_MAGIC: &[u8; 8] = b"dstkscrt";
pub const DEFAULT_CHUNK_SIZE: usize = 1024 * 1024;
pub const MAX_CHUNK_SIZE: usize = 16 * 1024 * 1024;
const FINAL_CHUNK: u8 = 1;
/// Exporter context of the per-stream AES-256-GCM key of stream version 1.
const STREAM_KEY_EXPORT_CONTEXT: &[u8] = b"dstack-encrypted-stream-key";
const XWING_ENC_LEN: usize = 1120;

/// Key establishment of a stream, selected by the header's version byte.
#[binrw]
#[brw(little)]
#[br(import(version: u8))]
#[allow(clippy::large_enum_variant)] // one header per stream
enum StreamKey {
    /// Version 0: ephemeral X25519 against the legacy env key; the shared
    /// secret is the AES-256-GCM key.
    #[br(pre_assert(version == 0))]
    X25519 { ephemeral_public_key: [u8; 32] },
    /// Version 1: HPKE X-Wing to the SealedEnv receiver key of the given
    /// epochs; the AES-256-GCM key is exported from the HPKE context.
    #[br(pre_assert(version == 1))]
    XWing {
        root_epoch: u32,
        app_epoch: u32,
        enc: [u8; XWING_ENC_LEN],
    },
}

#[binrw]
#[brw(little)]
struct StreamHeader {
    #[br(temp)]
    #[bw(calc = key.version())]
    version: u8,
    #[br(args(version))]
    key: StreamKey,
    nonce_prefix: [u8; 8],
    chunk_size: u32,
}

impl StreamKey {
    fn version(&self) -> u8 {
        match self {
            Self::X25519 { .. } => 0,
            Self::XWing { .. } => 1,
        }
    }
}

/// Public key a stream is encrypted to.
pub enum StreamRecipient<'a> {
    /// Stream version 0, readable by every image with chunked decryption.
    X25519([u8; 32]),
    /// Stream version 1.
    XWing {
        public_key: &'a [u8],
        root_epoch: u32,
        app_epoch: u32,
    },
}

/// App keys a CVM holds to open a stream.
pub struct StreamSecrets<'a> {
    pub env_crypt_key: &'a [u8],
    pub sealed_env_xwing_key: &'a [u8],
    pub root_epoch: u32,
    pub app_epoch: u32,
}

fn stream_info(root_epoch: u32, app_epoch: u32) -> Vec<u8> {
    format!("dstack-encrypted-stream-v1:{root_epoch}:{app_epoch}").into_bytes()
}

fn x25519_stream_cipher(shared_secret: [u8; 32]) -> Result<Aes256Gcm> {
    ensure!(
        !shared_secret.iter().all(|byte| *byte == 0),
        "invalid X25519 shared secret"
    );
    Aes256Gcm::new_from_slice(&shared_secret).map_err(|e| anyhow!("failed to create cipher: {e}"))
}

fn export_stream_cipher(
    export: impl FnOnce(&mut [u8; 32]) -> Result<(), hpke::HpkeError>,
) -> Result<Aes256Gcm> {
    let mut key = [0u8; 32];
    export(&mut key).map_err(|e| anyhow!("failed to export stream key: {e}"))?;
    Aes256Gcm::new_from_slice(&key).map_err(|e| anyhow!("failed to create cipher: {e}"))
}

fn stream_encryptor(recipient: StreamRecipient<'_>) -> Result<(StreamKey, Aes256Gcm)> {
    use hpke::{aead::AesGcm256, kdf::HkdfSha256, kem::XWing, Deserializable, OpModeS};
    match recipient {
        StreamRecipient::X25519(remote_public_key) => {
            let mut ephemeral_secret = [0u8; 32];
            getrandom::fill(&mut ephemeral_secret)
                .context("failed to generate ephemeral secret")?;
            let ephemeral_secret = StaticSecret::from(ephemeral_secret);
            let shared_secret = ephemeral_secret
                .diffie_hellman(&PublicKey::from(remote_public_key))
                .to_bytes();
            Ok((
                StreamKey::X25519 {
                    ephemeral_public_key: PublicKey::from(&ephemeral_secret).to_bytes(),
                },
                x25519_stream_cipher(shared_secret)?,
            ))
        }
        StreamRecipient::XWing {
            public_key,
            root_epoch,
            app_epoch,
        } => {
            let public_key = <XWing as hpke::Kem>::PublicKey::from_bytes(public_key)
                .map_err(|_| anyhow!("invalid X-Wing public key"))?;
            let (enc, context) = hpke::setup_sender::<AesGcm256, HkdfSha256, XWing>(
                &OpModeS::Base,
                &public_key,
                &stream_info(root_epoch, app_epoch),
            )
            .map_err(|e| anyhow!("failed to set up HPKE: {e}"))?;
            let cipher =
                export_stream_cipher(|key| context.export(STREAM_KEY_EXPORT_CONTEXT, key))?;
            Ok((
                StreamKey::XWing {
                    root_epoch,
                    app_epoch,
                    enc: hpke::Serializable::to_bytes(&enc).into(),
                },
                cipher,
            ))
        }
    }
}

fn stream_decryptor(key: &StreamKey, secrets: &StreamSecrets<'_>) -> Result<Aes256Gcm> {
    use hpke::{aead::AesGcm256, kdf::HkdfSha256, kem::XWing, Deserializable, OpModeR};
    match key {
        StreamKey::X25519 {
            ephemeral_public_key,
        } => {
            let secret: [u8; 32] = secrets
                .env_crypt_key
                .try_into()
                .context("stream version 0 needs a 32-byte env crypt key")?;
            x25519_stream_cipher(dh_agree(secret, *ephemeral_public_key))
        }
        StreamKey::XWing {
            root_epoch,
            app_epoch,
            enc,
        } => {
            ensure!(
                (*root_epoch, *app_epoch) == (secrets.root_epoch, secrets.app_epoch),
                "stream was encrypted for root epoch {root_epoch}, app epoch {app_epoch}, \
                 but the keys are of root epoch {}, app epoch {}",
                secrets.root_epoch,
                secrets.app_epoch
            );
            let secret = <XWing as hpke::Kem>::PrivateKey::from_bytes(secrets.sealed_env_xwing_key)
                .map_err(|_| anyhow!("stream version 1 needs a 32-byte SealedEnv X-Wing key"))?;
            let enc = <XWing as hpke::Kem>::EncappedKey::from_bytes(enc)
                .map_err(|_| anyhow!("invalid stream encapsulated key"))?;
            let context = hpke::setup_receiver::<AesGcm256, HkdfSha256, XWing>(
                &OpModeR::Base,
                &secret,
                &enc,
                &stream_info(*root_epoch, *app_epoch),
            )
            .map_err(|e| anyhow!("failed to set up HPKE: {e}"))?;
            export_stream_cipher(|key| context.export(STREAM_KEY_EXPORT_CONTEXT, key))
        }
    }
}

#[binrw]
#[brw(little)]
struct FrameHeader {
    flags: u8,
    plaintext_len: u32,
}

pub fn dh_agree(secret: [u8; 32], their_pubkey: [u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(secret);
    let their_public = PublicKey::from(their_pubkey);
    let shared_secret = secret.diffie_hellman(&their_public);
    shared_secret.to_bytes()
}

pub fn dh_decrypt(secret: [u8; 32], ciphertext: &[u8]) -> Result<Vec<u8>> {
    // Extract components (matching JS implementation)
    let ephemeral_pubkey = ciphertext
        .get(..32)
        .ok_or(anyhow!("invalid ephemeral public key length"))?
        .try_into()
        .map_err(|_| anyhow!("invalid ephemeral public key length"))?;
    let iv = &ciphertext.get(32..44).ok_or(anyhow!("invalid IV length"))?;
    let ciphertext = &ciphertext
        .get(44..)
        .ok_or(anyhow!("invalid ciphertext length"))?;

    // Derive shared secret using X25519
    let shared_secret = dh_agree(secret, ephemeral_pubkey);
    if shared_secret.iter().all(|byte| *byte == 0) {
        return Err(anyhow!("invalid X25519 shared secret"));
    }

    // Create AES-GCM cipher
    let cipher = Aes256Gcm::new_from_slice(&shared_secret)
        .map_err(|e| anyhow!("failed to create cipher: {}", e))?;

    // Decrypt using AES-GCM
    cipher
        .decrypt(Nonce::<Aes256Gcm>::from_slice(iv), ciphertext.as_ref())
        .map_err(|e| anyhow!("Decryption failed: {}", e))
}

/// Encrypt to `remote_public_key` in the format [`dh_decrypt`] reads:
/// ephemeral public key, IV, then the AES-GCM ciphertext.
#[cfg(test)]
pub fn dh_encrypt(remote_public_key: [u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut ephemeral_secret = [0u8; 32];
    getrandom::fill(&mut ephemeral_secret).context("failed to generate ephemeral secret")?;
    let ephemeral_secret = StaticSecret::from(ephemeral_secret);
    let shared_secret = ephemeral_secret
        .diffie_hellman(&PublicKey::from(remote_public_key))
        .to_bytes();
    ensure!(
        !shared_secret.iter().all(|byte| *byte == 0),
        "invalid X25519 shared secret"
    );
    let cipher = Aes256Gcm::new_from_slice(&shared_secret)
        .map_err(|e| anyhow!("failed to create cipher: {e}"))?;
    let mut iv = [0u8; 12];
    getrandom::fill(&mut iv).context("failed to generate IV")?;
    let ciphertext = cipher
        .encrypt(Nonce::<Aes256Gcm>::from_slice(&iv), plaintext)
        .map_err(|e| anyhow!("encryption failed: {e}"))?;
    Ok([
        PublicKey::from(&ephemeral_secret).as_bytes(),
        &iv[..],
        &ciphertext,
    ]
    .concat())
}

fn stream_nonce(prefix: &[u8; 8], index: u32) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(prefix);
    nonce[8..].copy_from_slice(&index.to_be_bytes());
    nonce
}

fn stream_aad(header: &StreamHeader, index: u32, frame_header: &FrameHeader) -> Result<Vec<u8>> {
    let mut aad = Cursor::new(Vec::new());
    aad.write_all(STREAM_MAGIC)
        .context("failed to encode stream magic as AAD")?;
    header
        .write(&mut aad)
        .context("failed to encode stream header as AAD")?;
    index
        .write_le(&mut aad)
        .context("failed to encode chunk index as AAD")?;
    frame_header
        .write(&mut aad)
        .context("failed to encode frame header as AAD")?;
    Ok(aad.into_inner())
}

/// Encrypts a reader as independently authenticated chunks.
pub fn encrypt_stream(
    recipient: StreamRecipient<'_>,
    mut input: impl Read,
    mut output: impl Write,
    chunk_size: usize,
) -> Result<()> {
    ensure!(
        (1..=MAX_CHUNK_SIZE).contains(&chunk_size),
        "chunk size must be between 1 and {MAX_CHUNK_SIZE} bytes"
    );

    let (key, cipher) = stream_encryptor(recipient)?;
    let mut nonce_prefix = [0u8; 8];
    getrandom::fill(&mut nonce_prefix).context("failed to generate nonce prefix")?;
    let header = StreamHeader {
        key,
        nonce_prefix,
        chunk_size: chunk_size as u32,
    };
    output
        .write_all(STREAM_MAGIC)
        .context("failed to write stream magic")?;
    header
        .write(&mut NoSeek::new(&mut output))
        .context("failed to write stream header")?;

    let mut current = vec![0u8; chunk_size];
    let mut next = vec![0u8; chunk_size];
    let mut current_len = read_chunk(&mut input, &mut current)?;
    let mut index = 0u32;
    loop {
        let next_len = read_chunk(&mut input, &mut next)?;
        let final_chunk = next_len == 0;
        let flags = if final_chunk { FINAL_CHUNK } else { 0 };
        let frame_header = FrameHeader {
            flags,
            plaintext_len: current_len as u32,
        };
        let aad = stream_aad(&header, index, &frame_header)?;
        let nonce = stream_nonce(&nonce_prefix, index);
        let encrypted = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: &current[..current_len],
                    aad: &aad,
                },
            )
            .map_err(|e| anyhow!("failed to encrypt chunk {index}: {e}"))?;
        frame_header
            .write(&mut NoSeek::new(&mut output))
            .with_context(|| format!("failed to write header for chunk {index}"))?;
        output
            .write_all(&encrypted)
            .with_context(|| format!("failed to write chunk {index}"))?;
        if final_chunk {
            break;
        }
        index = index.checked_add(1).context("too many chunks")?;
        std::mem::swap(&mut current, &mut next);
        current_len = next_len;
    }
    output.flush().context("failed to flush encrypted output")?;
    Ok(())
}

fn read_chunk(input: &mut impl Read, buffer: &mut [u8]) -> Result<usize> {
    let mut read = 0;
    while read < buffer.len() {
        match input
            .read(&mut buffer[read..])
            .context("failed to read input")?
        {
            0 => break,
            n => read += n,
        }
    }
    Ok(read)
}

/// Decrypts a chunked stream after the caller has consumed [`STREAM_MAGIC`].
pub fn decrypt_stream(
    secrets: &StreamSecrets<'_>,
    mut input: impl Read,
    mut output: impl Write,
) -> Result<()> {
    let header = StreamHeader::read(&mut NoSeek::new(&mut input))
        .context("invalid or unsupported stream header")?;
    let chunk_size = header.chunk_size as usize;
    ensure!(
        (1..=MAX_CHUNK_SIZE).contains(&chunk_size),
        "invalid chunk size: {chunk_size}"
    );

    let cipher = stream_decryptor(&header.key, secrets)?;

    let mut index = 0u32;
    loop {
        let frame_header = FrameHeader::read(&mut NoSeek::new(&mut input))
            .with_context(|| format!("missing final chunk at chunk {index}"))?;
        ensure!(
            frame_header.flags & !FINAL_CHUNK == 0,
            "invalid chunk flags"
        );
        let final_chunk = frame_header.flags == FINAL_CHUNK;
        let plaintext_len = frame_header.plaintext_len as usize;
        ensure!(plaintext_len <= chunk_size, "chunk {index} is too large");
        ensure!(
            final_chunk || plaintext_len == chunk_size,
            "non-final chunk {index} has an invalid length"
        );

        let mut encrypted = vec![0u8; plaintext_len + 16];
        input
            .read_exact(&mut encrypted)
            .with_context(|| format!("truncated chunk {index}"))?;
        let nonce = stream_nonce(&header.nonce_prefix, index);
        let aad = stream_aad(&header, index, &frame_header)?;
        let plaintext = cipher
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: &encrypted,
                    aad: &aad,
                },
            )
            .map_err(|e| anyhow!("failed to decrypt chunk {index}: {e}"))?;
        output
            .write_all(&plaintext)
            .with_context(|| format!("failed to write chunk {index}"))?;

        if final_chunk {
            let mut trailing = [0u8; 1];
            ensure!(
                input.read(&mut trailing).context("failed to read input")? == 0,
                "trailing data after final chunk"
            );
            output.flush().context("failed to flush plaintext output")?;
            return Ok(());
        }
        index = index.checked_add(1).context("too many chunks")?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dh_encrypt_round_trips_through_dh_decrypt() {
        let secret = [7u8; 32];
        let public = PublicKey::from(&StaticSecret::from(secret)).to_bytes();
        let ciphertext = dh_encrypt(public, b"env").unwrap();
        assert_eq!(dh_decrypt(secret, &ciphertext).unwrap(), b"env");
        assert!(dh_decrypt([8u8; 32], &ciphertext).is_err());
    }

    #[test]
    fn test_dh_agree() {
        use rand::Rng;
        let secret = rand::thread_rng().gen::<[u8; 32]>();
        let pubkey = rand::thread_rng().gen::<[u8; 32]>();
        let shared = dh_agree(secret, pubkey);
        assert_eq!(shared.len(), 32);
        println!("secret: {:?}", hex::encode(secret));
        println!("pubkey: {:?}", hex::encode(pubkey));
        println!("shared: {:?}", hex::encode(shared));
    }

    #[test]
    fn test_dh_decrypt_invalid_input() {
        let secret = [0u8; 32];

        // Test empty input
        assert!(dh_decrypt(secret, &[]).is_err());

        // Test input too short for public key
        assert!(dh_decrypt(secret, &[0u8; 31]).is_err());

        // Test input too short for IV
        assert!(dh_decrypt(secret, &[0u8; 43]).is_err());

        // Test input with no ciphertext
        assert!(dh_decrypt(secret, &[0u8; 44]).is_err());
    }

    #[test]
    fn test_dh_decrypt() {
        let secret: [u8; 32] =
            hex::decode("7c282bf94b35dc47801dc953bfa0896fc2bd313381d3e8eca4e42f6536d2a96f")
                .unwrap()
                .try_into()
                .unwrap();
        let ciphertext = hex::decode("0bd18749612f4c8b9dd583c7d6a646b90abd34e3c731a7708d0caf9039095641e1f0948e775f0b7351788db7f246d51806954626dcccb6a60d64665ca3715c6bef75616cab476d27bba04080361200d6a58cec").unwrap();
        let decrypted = dh_decrypt(secret, &ciphertext).unwrap();
        let decrypted_str = String::from_utf8(decrypted).unwrap();
        assert_eq!(decrypted_str, "[{\"key\":\"\",\"value\":\"\"}]");
    }

    fn secrets(secret: &[u8; 32], root_epoch: u32, app_epoch: u32) -> StreamSecrets<'_> {
        StreamSecrets {
            env_crypt_key: secret,
            sealed_env_xwing_key: secret,
            root_epoch,
            app_epoch,
        }
    }

    fn encrypt(recipient: StreamRecipient<'_>, plaintext: &[u8], chunk_size: usize) -> Vec<u8> {
        let mut encrypted = Vec::new();
        encrypt_stream(recipient, plaintext, &mut encrypted, chunk_size).unwrap();
        assert_eq!(&encrypted[..STREAM_MAGIC.len()], STREAM_MAGIC);
        encrypted.drain(..STREAM_MAGIC.len());
        encrypted
    }

    fn decrypt(secrets: &StreamSecrets<'_>, encrypted: &[u8]) -> Result<Vec<u8>> {
        let mut decrypted = Vec::new();
        decrypt_stream(secrets, encrypted, &mut decrypted)?;
        Ok(decrypted)
    }

    #[test]
    fn test_stream_roundtrip() {
        let secret = [7u8; 32];
        let x25519 = PublicKey::from(&StaticSecret::from(secret)).to_bytes();
        let xwing = sealed_env_public_key(2, &secret).unwrap();
        let plaintext = vec![0x5a; 2500];
        for (recipient, version) in [
            (StreamRecipient::X25519(x25519), 0),
            (
                StreamRecipient::XWing {
                    public_key: &xwing,
                    root_epoch: 3,
                    app_epoch: 1,
                },
                1,
            ),
        ] {
            let encrypted = encrypt(recipient, &plaintext, 1024);
            assert_eq!(encrypted[0], version);
            assert_eq!(
                decrypt(&secrets(&secret, 3, 1), &encrypted).unwrap(),
                plaintext
            );
        }
    }

    #[test]
    fn test_stream_rejects_tampering_and_truncation() {
        let secret = [7u8; 32];
        let x25519 = PublicKey::from(&StaticSecret::from(secret)).to_bytes();
        let xwing = sealed_env_public_key(2, &secret).unwrap();
        let current = secrets(&secret, 3, 1);
        for recipient in [
            StreamRecipient::X25519(x25519),
            StreamRecipient::XWing {
                public_key: &xwing,
                root_epoch: 3,
                app_epoch: 1,
            },
        ] {
            let encrypted = encrypt(recipient, b"hello", 4);

            let mut unknown_version = encrypted.clone();
            unknown_version[0] = 2;
            assert!(decrypt(&current, &unknown_version).is_err());

            let mut tampered = encrypted.clone();
            *tampered.last_mut().unwrap() ^= 1;
            assert!(decrypt(&current, &tampered).is_err());

            assert!(decrypt(&current, &encrypted[..encrypted.len() - 1]).is_err());
        }
    }

    #[test]
    fn xwing_stream_binds_its_epochs() {
        let secret = [7u8; 32];
        let xwing = sealed_env_public_key(2, &secret).unwrap();
        let encrypted = encrypt(
            StreamRecipient::XWing {
                public_key: &xwing,
                root_epoch: 3,
                app_epoch: 1,
            },
            b"hello",
            4,
        );
        let err = decrypt(&secrets(&secret, 3, 2), &encrypted).unwrap_err();
        assert!(
            err.to_string().contains("root epoch 3, app epoch 1"),
            "{err}"
        );
        assert!(decrypt(&secrets(&[8; 32], 3, 1), &encrypted).is_err());
        // Rewriting the header epochs to match other keys breaks the HPKE info.
        let mut relabeled = encrypted;
        relabeled[5..9].copy_from_slice(&2u32.to_le_bytes());
        assert!(decrypt(&secrets(&secret, 3, 2), &relabeled).is_err());
    }
}

/// Run `$body` with `$kem` bound to the HPKE KEM of SealedEnv `$version`.
macro_rules! with_sealed_env_kem {
    ($version:expr, $kem:ident => $body:expr) => {
        match $version {
            1 => {
                type $kem = hpke::kem::X25519HkdfSha256;
                $body
            }
            2 => {
                type $kem = hpke::kem::XWing;
                $body
            }
            version => anyhow::bail!("unsupported sealed env version: {version}"),
        }
    };
}

/// Derive the SealedEnv receiver public key of `version` from its 32-byte private key.
pub fn sealed_env_public_key(version: u32, secret: &[u8]) -> Result<Vec<u8>> {
    use hpke::{Deserializable, Kem as _, Serializable};
    with_sealed_env_kem!(version, K => {
        let secret = <K as hpke::Kem>::PrivateKey::from_bytes(secret)
            .map_err(|_| anyhow!("invalid sealed env private key"))?;
        Ok(K::sk_to_pk(&secret).to_bytes().to_vec())
    })
}

/// Encrypt a sealed environment with the HPKE suite of `version`, returning `(enc, ciphertext)`.
///
/// Version 1 uses DHKEM(X25519, HKDF-SHA256) and version 2 uses X-Wing, both with
/// HKDF-SHA256 and AES-256-GCM.
pub fn sealed_env_encrypt(
    version: u32,
    public_key: &[u8],
    info: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    use hpke::{aead::AesGcm256, kdf::HkdfSha256, Deserializable, OpModeS, Serializable};
    with_sealed_env_kem!(version, K => {
        let public_key = <K as hpke::Kem>::PublicKey::from_bytes(public_key)
            .map_err(|_| anyhow!("invalid sealed env public key"))?;
        let (enc, ciphertext) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, K>(
            &OpModeS::Base,
            &public_key,
            info,
            plaintext,
            &[],
        )
        .map_err(|e| anyhow!("sealed env encryption failed: {e}"))?;
        Ok((enc.to_bytes().to_vec(), ciphertext))
    })
}

/// Decrypt a sealed environment encrypted with the HPKE suite of `version`.
pub fn sealed_env_decrypt(
    version: u32,
    secret: &[u8],
    info: &[u8],
    enc: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    use hpke::{aead::AesGcm256, kdf::HkdfSha256, Deserializable, OpModeR, Serializable};
    with_sealed_env_kem!(version, K => {
        let enc_len = <<K as hpke::Kem>::EncappedKey as Serializable>::size();
        ensure!(
            enc.len() == enc_len,
            "sealed env encapsulated key must be {enc_len} bytes"
        );
        let secret = <K as hpke::Kem>::PrivateKey::from_bytes(secret)
            .map_err(|_| anyhow!("invalid sealed env private key"))?;
        let enc = <K as hpke::Kem>::EncappedKey::from_bytes(enc)
            .map_err(|_| anyhow!("invalid sealed env encapsulated key"))?;
        hpke::single_shot_open::<AesGcm256, HkdfSha256, K>(
            &OpModeR::Base,
            &secret,
            &enc,
            info,
            ciphertext,
            &[],
        )
        .map_err(|e| anyhow!("sealed env decryption failed: {e}"))
    })
}

#[cfg(test)]
mod sealed_env_tests {
    use super::*;

    #[test]
    fn opens_sdk_envelopes() {
        use base64::Engine as _;
        for source in [
            include_str!("../../../sdk/fixtures/sealed-env/python.json"),
            include_str!("../../../sdk/fixtures/sealed-env/javascript.json"),
            include_str!("../../../sdk/fixtures/sealed-env/python-v2.json"),
            include_str!("../../../sdk/fixtures/sealed-env/javascript-v2.json"),
        ] {
            let fixture: serde_json::Value = serde_json::from_str(source).unwrap();
            let envelope = &fixture["sealed_env"];
            let decode = |name: &str| {
                base64::engine::general_purpose::STANDARD
                    .decode(envelope[name].as_str().unwrap())
                    .unwrap()
            };
            let version = envelope["version"].as_u64().unwrap() as u32;
            let secret = hex::decode(fixture["private_key"].as_str().unwrap()).unwrap();
            assert_eq!(
                hex::encode(sealed_env_public_key(version, &secret).unwrap()),
                fixture["public_key"].as_str().unwrap()
            );
            let plaintext = sealed_env_decrypt(
                version,
                &secret,
                format!("dstack-sealed-env-v{version}:3:0").as_bytes(),
                &decode("enc"),
                &decode("ciphertext"),
            )
            .unwrap();
            let decoded: serde_json::Value = serde_json::from_slice(&plaintext).unwrap();
            assert_eq!(decoded["env"], fixture["env"]);
        }
    }

    #[test]
    fn sealed_env_round_trips_and_binds_info() {
        let secret = [7; 32];
        for (version, enc_len) in [(1, 32), (2, 1120)] {
            let public = sealed_env_public_key(version, &secret).unwrap();
            let info = format!("dstack-sealed-env-v{version}:3:0");
            let (enc, ciphertext) =
                sealed_env_encrypt(version, &public, info.as_bytes(), b"secret env").unwrap();
            assert_eq!(enc.len(), enc_len);
            let open = |version, info: &[u8], ciphertext: &[u8]| {
                sealed_env_decrypt(version, &secret, info, &enc, ciphertext)
            };
            assert_eq!(
                open(version, info.as_bytes(), &ciphertext).unwrap(),
                b"secret env"
            );
            let wrong_info = format!("dstack-sealed-env-v{version}:4:0");
            assert!(open(version, wrong_info.as_bytes(), &ciphertext).is_err());
            let other_version = 3 - version;
            assert!(open(other_version, info.as_bytes(), &ciphertext).is_err());
            let mut tampered = ciphertext;
            *tampered.last_mut().unwrap() ^= 1;
            assert!(open(version, info.as_bytes(), &tampered).is_err());
        }
        assert_eq!(sealed_env_public_key(2, &secret).unwrap().len(), 1216);
        assert!(sealed_env_public_key(3, &secret).is_err());
    }
}
