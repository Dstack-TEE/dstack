// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use or_panic::ResultOrPanic;
use serde::{Deserialize, Serialize};
use serde_human_bytes as hex_bytes;
use serde_with::skip_serializing_none;
use sha2::Sha256;
use sha3::{Digest, Keccak256};
use std::{error::Error, fmt};

use crate::KeyProviderKind;

const MR_CONFIG_V3_DOCUMENT_HASH_DOMAIN: &[u8] = b"dstack-mr-config-v3:";

pub enum MrConfig<'a> {
    V1 {
        compose_hash: &'a [u8; 32],
    },
    V2 {
        compose_hash: &'a [u8; 32],
        app_id: &'a [u8; 20],
        key_provider: KeyProviderKind,
        key_provider_id: &'a [u8],
    },
}

fn key_provider_kind_byte(key_provider: KeyProviderKind) -> u8 {
    match key_provider {
        KeyProviderKind::None => 0,
        KeyProviderKind::Local => 1,
        KeyProviderKind::Kms => 2,
        KeyProviderKind::Tpm => 3,
        KeyProviderKind::SevSnp => 4,
        KeyProviderKind::TdxSeal => 5,
    }
}

impl MrConfig<'_> {
    pub fn to_mr_config_id(&self) -> [u8; 48] {
        match self {
            MrConfig::V1 { compose_hash } => {
                let mut config_id = [0u8; 48];
                config_id[0] = 1;
                config_id[1..33].copy_from_slice(*compose_hash);
                config_id
            }
            MrConfig::V2 {
                compose_hash,
                app_id,
                key_provider,
                key_provider_id,
            } => {
                let mut hasher = Keccak256::new();
                hasher.update(compose_hash);
                hasher.update(app_id);
                hasher.update([key_provider_kind_byte(*key_provider)]);
                hasher.update(key_provider_id);
                let digest = hasher.finalize();
                let mut config_id = [0u8; 48];
                config_id[0] = 2;
                config_id[1..33].copy_from_slice(digest.as_slice());
                config_id
            }
        }
    }
}

fn mr_config_v3_version() -> u8 {
    3
}

/// Platform-independent app/config binding document.
///
/// Hosts generate the document in JCS form, while verifiers hash the supplied
/// document bytes directly because the platform carrier binds the exact
/// document string.
#[derive(Debug)]
pub enum MrConfigDocumentError {
    Json(serde_json::Error),
}

impl fmt::Display for MrConfigDocumentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(err) => write!(f, "failed to parse mr_config document: {err}"),
        }
    }
}

impl Error for MrConfigDocumentError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Json(err) => Some(err),
        }
    }
}

impl From<serde_json::Error> for MrConfigDocumentError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MrConfigV3 {
    /// Document schema version, always 3. No serde default: `validate_mr_config`
    /// rejects anything but 3, and a default would have made an absent version
    /// mean 3 rather than fail that gate.
    pub version: u8,
    /// Optional application identity pin.
    #[serde(default, with = "hex_bytes")]
    pub app_id: Option<Vec<u8>>,
    #[serde(with = "hex_bytes")]
    pub compose_hash: Vec<u8>,
    /// Hash of the raw application GPU policy. GPU launches populate it;
    /// non-GPU and historical v3 launch documents omit it.
    #[serde(default, with = "hex_bytes")]
    pub gpu_policy_hash: Option<Vec<u8>>,
    pub key_provider: KeyProviderKind,
    #[serde(default, with = "hex_bytes")]
    pub key_provider_id: Option<Vec<u8>>,
    #[serde(default, with = "hex_bytes")]
    pub instance_id: Option<Vec<u8>>,
    /// Optional SHA-256 pins for init scripts, in execution order. An omitted
    /// field disables this check; an empty list requires no init scripts.
    #[serde(default, with = "crate::init_script_hashes::option")]
    pub init_script_hashes: Option<Vec<Vec<u8>>>,
    /// Optional app key epoch pin. The guest requests the keys of this app
    /// epoch from the KMS instead of the current one.
    #[serde(default)]
    pub app_epoch: Option<u32>,
}

impl MrConfigV3 {
    pub fn new(
        app_id: Vec<u8>,
        compose_hash: Vec<u8>,
        gpu_policy_hash: Option<Vec<u8>>,
        key_provider: KeyProviderKind,
        key_provider_id: Vec<u8>,
        instance_id: Vec<u8>,
    ) -> Self {
        Self {
            version: mr_config_v3_version(),
            app_id: (!app_id.is_empty()).then_some(app_id),
            compose_hash,
            gpu_policy_hash,
            key_provider,
            key_provider_id: (!key_provider_id.is_empty()).then_some(key_provider_id),
            instance_id: (!instance_id.is_empty()).then_some(instance_id),
            init_script_hashes: None,
            app_epoch: None,
        }
    }

    pub fn with_init_script_hashes(mut self, init_script_hashes: Vec<Vec<u8>>) -> Self {
        self.init_script_hashes = Some(init_script_hashes);
        self
    }

    pub fn with_app_epoch(mut self, app_epoch: Option<u32>) -> Self {
        self.app_epoch = app_epoch;
        self
    }

    pub fn to_snp_host_data(&self) -> [u8; 32] {
        Self::snp_host_data_from_document(&self.to_canonical_json())
    }

    pub fn to_tdx_mr_config_id(&self) -> [u8; 48] {
        Self::tdx_mr_config_id_from_document(&self.to_canonical_json())
    }

    pub fn to_canonical_json(&self) -> String {
        // JCS serialization of this owned struct cannot fail; panic loudly if
        // that invariant is ever broken.
        serde_jcs::to_string(self).or_panic("MrConfigV3 JCS serialization")
    }

    pub fn from_document(document: &str) -> Result<Self, MrConfigDocumentError> {
        Ok(serde_json::from_str(document)?)
    }

    pub fn snp_host_data_from_document(document: &str) -> [u8; 32] {
        Self::hash_document(document)
    }

    pub fn tdx_mr_config_id_from_document(document: &str) -> [u8; 48] {
        let digest = Self::hash_document(document);
        let mut config_id = [0u8; 48];
        config_id[0] = 3;
        config_id[1..33].copy_from_slice(&digest);
        config_id
    }

    fn hash_document(document: &str) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(MR_CONFIG_V3_DOCUMENT_HASH_DOMAIN);
        hasher.update([0]);
        hasher.update(document.as_bytes());
        hasher.finalize().into()
    }

    pub fn key_provider_name(&self) -> &'static str {
        self.key_provider.measurement_name()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sev_snp_provider_is_distinct_without_changing_legacy_codes() {
        let providers = [
            KeyProviderKind::None,
            KeyProviderKind::Local,
            KeyProviderKind::Kms,
            KeyProviderKind::Tpm,
            KeyProviderKind::SevSnp,
            KeyProviderKind::TdxSeal,
        ];
        for (code, provider) in providers.into_iter().enumerate() {
            assert_eq!(key_provider_kind_byte(provider), code as u8);
        }
        let snp = MrConfigV3::new(
            vec![1; 20],
            vec![2; 32],
            None,
            KeyProviderKind::SevSnp,
            vec![],
            vec![3; 20],
        );
        let mut other = snp.clone();
        other.key_provider = KeyProviderKind::None;
        assert_eq!(snp.key_provider_name(), "sev-snp");
        let document = snp.to_canonical_json();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&document).unwrap()["key_provider"],
            "sev-snp"
        );
        assert_eq!(MrConfigV3::from_document(&document).unwrap(), snp);
        assert_ne!(snp.to_snp_host_data(), other.to_snp_host_data());
    }

    #[test]
    fn mr_config_v3_hash_changes_with_app_identity() {
        let config = MrConfigV3::new(
            vec![0x11; 20],
            vec![0x22; 32],
            Some(vec![0x55; 32]),
            KeyProviderKind::Kms,
            vec![0x33; 32],
            vec![0x44; 20],
        );
        let mut changed = config.clone();
        changed.app_id.as_mut().expect("app_id is set")[0] ^= 0xff;

        assert_ne!(config.to_snp_host_data(), changed.to_snp_host_data());
        assert_eq!(config.to_snp_host_data().len(), 32);
        assert_ne!(config.to_tdx_mr_config_id(), changed.to_tdx_mr_config_id());
        assert_eq!(config.to_tdx_mr_config_id()[0], 3);

        let mut changed = config.clone();
        if let Some(gpu_policy_hash) = &mut changed.gpu_policy_hash {
            gpu_policy_hash[0] ^= 0xff;
        }
        assert_ne!(config.to_snp_host_data(), changed.to_snp_host_data());
        assert_ne!(config.to_tdx_mr_config_id(), changed.to_tdx_mr_config_id());
    }

    #[test]
    fn mr_config_v3_omits_gpu_policy_hash_for_non_gpu_launches() -> Result<(), Box<dyn Error>> {
        let config = MrConfigV3::new(
            vec![0x11; 20],
            vec![0x22; 32],
            None,
            KeyProviderKind::None,
            Vec::new(),
            vec![0x44; 20],
        );
        let document = config.to_canonical_json();

        assert!(!document.contains("gpu_policy_hash"));
        assert_eq!(MrConfigV3::from_document(&document)?, config);
        Ok(())
    }

    #[test]
    fn mr_config_v3_defaults_missing_app_id_to_empty() -> Result<(), Box<dyn Error>> {
        let config = MrConfigV3::from_document(
            r#"{"version":3,"compose_hash":"2222222222222222222222222222222222222222222222222222222222222222","key_provider":"none"}"#,
        )?;

        assert!(config.app_id.is_none());
        assert!(!config.to_canonical_json().contains("app_id"));
        Ok(())
    }

    #[test]
    fn mr_config_v3_binds_ordered_init_script_hashes() -> Result<(), Box<dyn Error>> {
        let config = MrConfigV3::new(
            vec![0x11; 20],
            vec![0x22; 32],
            None,
            KeyProviderKind::None,
            Vec::new(),
            vec![0x44; 20],
        )
        .with_init_script_hashes(vec![vec![0xaa; 32], vec![0xbb; 32]]);
        let document = config.to_canonical_json();
        let decoded = MrConfigV3::from_document(&document)?;

        assert_eq!(decoded.init_script_hashes, config.init_script_hashes);
        let reordered = MrConfigV3 {
            init_script_hashes: Some(vec![vec![0xbb; 32], vec![0xaa; 32]]),
            ..config.clone()
        };
        assert_ne!(config.to_snp_host_data(), reordered.to_snp_host_data());
        Ok(())
    }

    #[test]
    fn mr_config_v3_binds_app_epoch() -> Result<(), Box<dyn Error>> {
        let config = MrConfigV3::new(
            vec![0x11; 20],
            vec![0x22; 32],
            None,
            KeyProviderKind::Kms,
            vec![0x33; 32],
            vec![0x44; 20],
        );
        assert!(!config.to_canonical_json().contains("app_epoch"));
        let pinned = config.clone().with_app_epoch(Some(0));
        let document = pinned.to_canonical_json();

        assert!(document.contains(r#""app_epoch":0"#));
        assert_eq!(MrConfigV3::from_document(&document)?, pinned);
        assert_ne!(config.to_snp_host_data(), pinned.to_snp_host_data());
        Ok(())
    }

    #[test]
    fn mr_config_v3_generates_jcs_but_hashes_document_bytes() -> Result<(), Box<dyn Error>> {
        let config = MrConfigV3::new(
            vec![0x11; 20],
            vec![0x22; 32],
            Some(vec![0x55; 32]),
            KeyProviderKind::Kms,
            vec![0x33; 32],
            vec![0x44; 20],
        );
        let document = config.to_canonical_json();

        assert_eq!(
            document,
            concat!(
                "{\"app_id\":\"1111111111111111111111111111111111111111\",",
                "\"compose_hash\":\"2222222222222222222222222222222222222222222222222222222222222222\",",
                "\"gpu_policy_hash\":\"5555555555555555555555555555555555555555555555555555555555555555\",",
                "\"instance_id\":\"4444444444444444444444444444444444444444\",",
                "\"key_provider\":\"kms\",",
                "\"key_provider_id\":\"3333333333333333333333333333333333333333333333333333333333333333\",",
                "\"version\":3}"
            )
        );
        assert_eq!(MrConfigV3::from_document(&document)?, config);

        let pretty = serde_json::to_string_pretty(&config)?;
        assert_eq!(MrConfigV3::from_document(&pretty)?, config);
        assert_ne!(
            MrConfigV3::snp_host_data_from_document(&document),
            MrConfigV3::snp_host_data_from_document(&pretty)
        );
        Ok(())
    }

    /// `validate_mr_config` gates on `version != 3`, which only means anything
    /// if an absent `version` is absent. A serde default made every document
    /// that never mentions a version pass that gate as a v3 document.
    #[test]
    fn a_document_without_a_version_is_not_a_v3_document() {
        let err = MrConfigV3::from_document(concat!(
            "{\"compose_hash\":",
            "\"2222222222222222222222222222222222222222222222222222222222222222\",",
            "\"key_provider\":\"none\"}"
        ))
        .expect_err("a document without a version must not parse as v3");
        assert!(
            err.to_string().contains("version"),
            "unexpected error: {err}"
        );
    }
}
