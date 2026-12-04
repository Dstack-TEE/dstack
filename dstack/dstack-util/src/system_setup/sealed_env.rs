// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! Environment envelope encoding and encryption for guest boot migration.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub(super) struct SealedEnv {
    pub(super) version: u32,
    pub(super) root_epoch: u32,
    pub(super) app_epoch: u32,
    #[serde(with = "serde_human_bytes::base64")]
    pub(super) enc: Vec<u8>,
    #[serde(with = "serde_human_bytes::base64")]
    pub(super) ciphertext: Vec<u8>,
}

/// Version the guest seals with when it re-seals an env to the current epochs.
pub(super) const SEAL_VERSION: u32 = 2;

pub(super) fn sealed_env_info(version: u32, root: u32, app: u32) -> Vec<u8> {
    format!("dstack-sealed-env-v{version}:{root}:{app}").into_bytes()
}

pub(super) fn seal_env_at_epochs(
    version: u32,
    secret: &[u8],
    epoch: u32,
    app_epoch: u32,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let public = crate::crypto::sealed_env_public_key(version, secret)?;
    let (enc, ciphertext) = crate::crypto::sealed_env_encrypt(
        version,
        &public,
        &sealed_env_info(version, epoch, app_epoch),
        plaintext,
    )?;
    Ok(serde_json::to_vec(&SealedEnv {
        version,
        root_epoch: epoch,
        app_epoch,
        enc,
        ciphertext,
    })?)
}

impl SealedEnv {
    pub(super) fn open(&self, secret: &[u8]) -> Result<Vec<u8>> {
        crate::crypto::sealed_env_decrypt(
            self.version,
            secret,
            &sealed_env_info(self.version, self.root_epoch, self.app_epoch),
            &self.enc,
            &self.ciphertext,
        )
    }
}

pub(super) fn env_crypt_key(key: &[u8]) -> Result<[u8; 32]> {
    key.try_into()
        .ok()
        .context("encrypted env is present but the key provider gave no valid env crypt key")
}

#[cfg(test)]
pub(super) fn seal_env(secret: &[u8], epoch: u32, plaintext: &[u8]) -> Result<Vec<u8>> {
    seal_env_at_epochs(1, secret, epoch, 0, plaintext)
}
