// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! WireGuard pre-shared keys for the tunnels between a CVM and the gateway.
//!
//! A WireGuard handshake rests on Curve25519, so traffic recorded today can be
//! decrypted by whoever later breaks it. Mixing in a symmetric pre-shared key
//! is WireGuard's post-quantum mitigation, as long as the key itself never
//! crossed a quantum-vulnerable channel: the CVM generates it and sends it in
//! `RegisterCvm`, over RA-TLS.
//!
//! The key is a secret, so this type never prints it: `Debug` is redacted and
//! errors never quote the input.

use std::fmt;

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Length of a WireGuard pre-shared key in bytes.
pub const WG_PRESHARED_KEY_LEN: usize = 32;

/// A well-formed WireGuard pre-shared key: 32 bytes, not all zero.
///
/// All zeros is what WireGuard uses when no key is configured, so accepting it
/// would claim a protection the tunnel does not have.
///
/// Serialized as the base64 string `wg` reads, so a value that decodes is one
/// that renders into a config `wg syncconf` accepts.
#[derive(Clone, PartialEq, Eq)]
pub struct WgPresharedKey([u8; WG_PRESHARED_KEY_LEN]);

impl WgPresharedKey {
    /// Parse raw key bytes, as carried in `RegisterCvmRequest`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let Ok(key) = <[u8; WG_PRESHARED_KEY_LEN]>::try_from(bytes) else {
            bail!(
                "WireGuard preshared key must be {WG_PRESHARED_KEY_LEN} bytes, got {}",
                bytes.len()
            );
        };
        if key == [0; WG_PRESHARED_KEY_LEN] {
            bail!("WireGuard preshared key is all zeros");
        }
        Ok(Self(key))
    }

    /// Parse the base64 form `wg` uses.
    pub fn from_base64(encoded: &str) -> Result<Self> {
        let bytes = STANDARD
            .decode(encoded)
            .ok()
            .context("WireGuard preshared key is not valid base64")?;
        Self::from_bytes(&bytes)
    }

    /// The raw key bytes.
    pub fn as_bytes(&self) -> &[u8; WG_PRESHARED_KEY_LEN] {
        &self.0
    }

    /// The base64 form `wg` reads as `PresharedKey`.
    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.0)
    }
}

impl fmt::Debug for WgPresharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WgPresharedKey(<redacted>)")
    }
}

impl Serialize for WgPresharedKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_base64())
    }
}

impl<'de> Deserialize<'de> for WgPresharedKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        Self::from_base64(&encoded).map_err(|err| serde::de::Error::custom(format!("{err:#}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_base64_and_serde() {
        let key = WgPresharedKey::from_bytes(&[7; 32]).unwrap();
        assert_eq!(WgPresharedKey::from_base64(&key.to_base64()).unwrap(), key);
        let json = serde_json::to_string(&key).unwrap();
        assert_eq!(json, format!("\"{}\"", key.to_base64()));
        assert_eq!(serde_json::from_str::<WgPresharedKey>(&json).unwrap(), key);
    }

    #[test]
    fn rejects_malformed_keys() {
        assert!(WgPresharedKey::from_bytes(&[]).is_err());
        assert!(WgPresharedKey::from_bytes(&[7; 31]).is_err());
        assert!(WgPresharedKey::from_bytes(&[7; 33]).is_err());
        assert!(WgPresharedKey::from_bytes(&[0; 32]).is_err());
        assert!(WgPresharedKey::from_base64("not base64!").is_err());
        assert!(WgPresharedKey::from_base64(&STANDARD.encode([7; 16])).is_err());
        assert!(serde_json::from_str::<WgPresharedKey>("\"AAAA\"").is_err());
    }

    #[test]
    fn never_prints_the_key() {
        let key = WgPresharedKey::from_bytes(&[0xab; 32]).unwrap();
        let shown = format!("{key:?} {:?}", Some(&key));
        assert!(!shown.contains(&key.to_base64()), "{shown}");
        assert!(!shown.contains("171"), "{shown}");
        let err = WgPresharedKey::from_base64("c2VjcmV0").unwrap_err();
        assert!(!format!("{err:#}").contains("c2VjcmV0"));
    }
}
