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
const STREAM_VERSION: u8 = 0;
const FINAL_CHUNK: u8 = 1;

#[binrw]
#[brw(little)]
struct StreamHeader {
    version: u8,
    ephemeral_public_key: [u8; 32],
    nonce_prefix: [u8; 8],
    chunk_size: u32,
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
pub fn dh_encrypt_stream(
    remote_public_key: [u8; 32],
    mut input: impl Read,
    mut output: impl Write,
    chunk_size: usize,
) -> Result<()> {
    ensure!(
        (1..=MAX_CHUNK_SIZE).contains(&chunk_size),
        "chunk size must be between 1 and {MAX_CHUNK_SIZE} bytes"
    );

    let mut ephemeral_secret = [0u8; 32];
    getrandom::fill(&mut ephemeral_secret).context("failed to generate ephemeral secret")?;
    let ephemeral_secret = StaticSecret::from(ephemeral_secret);
    let ephemeral_public_key = PublicKey::from(&ephemeral_secret).to_bytes();
    let remote_public_key = PublicKey::from(remote_public_key);
    let shared_secret = ephemeral_secret
        .diffie_hellman(&remote_public_key)
        .to_bytes();
    ensure!(
        !shared_secret.iter().all(|byte| *byte == 0),
        "invalid X25519 shared secret"
    );
    let cipher = Aes256Gcm::new_from_slice(&shared_secret)
        .map_err(|e| anyhow!("failed to create cipher: {e}"))?;

    let mut nonce_prefix = [0u8; 8];
    getrandom::fill(&mut nonce_prefix).context("failed to generate nonce prefix")?;
    let header = StreamHeader {
        version: STREAM_VERSION,
        ephemeral_public_key,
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
pub fn dh_decrypt_stream(
    secret: [u8; 32],
    mut input: impl Read,
    mut output: impl Write,
) -> Result<()> {
    let header =
        StreamHeader::read(&mut NoSeek::new(&mut input)).context("invalid stream header")?;
    ensure!(
        header.version == STREAM_VERSION,
        "unsupported stream version: {}",
        header.version
    );
    let chunk_size = header.chunk_size as usize;
    ensure!(
        (1..=MAX_CHUNK_SIZE).contains(&chunk_size),
        "invalid chunk size: {chunk_size}"
    );

    let shared_secret = dh_agree(secret, header.ephemeral_public_key);
    ensure!(
        !shared_secret.iter().all(|byte| *byte == 0),
        "invalid X25519 shared secret"
    );
    let cipher = Aes256Gcm::new_from_slice(&shared_secret)
        .map_err(|e| anyhow!("failed to create cipher: {e}"))?;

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

    #[test]
    fn test_stream_roundtrip() {
        let secret = StaticSecret::random_from_rng(rand::thread_rng());
        let public_key = PublicKey::from(&secret).to_bytes();
        let plaintext = vec![0x5a; 2500];
        let mut encrypted = Vec::new();
        dh_encrypt_stream(public_key, plaintext.as_slice(), &mut encrypted, 1024).unwrap();
        assert_eq!(&encrypted[..STREAM_MAGIC.len()], STREAM_MAGIC);

        let mut decrypted = Vec::new();
        dh_decrypt_stream(
            secret.to_bytes(),
            &encrypted[STREAM_MAGIC.len()..],
            &mut decrypted,
        )
        .unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_stream_rejects_tampering_and_truncation() {
        let secret = StaticSecret::random_from_rng(rand::thread_rng());
        let public_key = PublicKey::from(&secret).to_bytes();
        let mut encrypted = Vec::new();
        dh_encrypt_stream(public_key, b"hello".as_slice(), &mut encrypted, 4).unwrap();

        let mut unknown_version = encrypted.clone();
        unknown_version[STREAM_MAGIC.len()] = STREAM_VERSION + 1;
        assert!(dh_decrypt_stream(
            secret.to_bytes(),
            &unknown_version[STREAM_MAGIC.len()..],
            Vec::new(),
        )
        .is_err());

        let mut tampered = encrypted.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(dh_decrypt_stream(
            secret.to_bytes(),
            &tampered[STREAM_MAGIC.len()..],
            Vec::new(),
        )
        .is_err());

        encrypted.truncate(encrypted.len() - 1);
        assert!(dh_decrypt_stream(
            secret.to_bytes(),
            &encrypted[STREAM_MAGIC.len()..],
            Vec::new(),
        )
        .is_err());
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
        ] {
            let fixture: serde_json::Value = serde_json::from_str(source).unwrap();
            let envelope = &fixture["sealed_env"];
            let decode = |name: &str| {
                base64::engine::general_purpose::STANDARD
                    .decode(envelope[name].as_str().unwrap())
                    .unwrap()
            };
            let plaintext = sealed_env_decrypt(
                1,
                &hex::decode(fixture["private_key"].as_str().unwrap()).unwrap(),
                b"dstack-sealed-env-v1:3:0",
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
