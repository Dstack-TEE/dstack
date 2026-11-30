// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use anyhow::{bail, Context, Result};
use dstack_attest::attestation::{detect_tee_variant, Attestation, AttestationQuote, TeeVariant};
use dstack_types::{
    mr_config::{MrConfig, MrConfigV3},
    shared_filenames::{host_shared_dir, SYS_CONFIG},
    KeyProviderKind, SysConfig,
};
use tracing::info;

#[derive(Clone, Copy)]
struct LocalMrConfigValues<'a> {
    compose_hash: &'a [u8; 32],
    gpu_policy_hash: &'a [u8; 32],
    init_script_hashes: &'a [Vec<u8>],
    app_id: &'a [u8; 20],
    instance_id: &'a [u8],
    key_provider: KeyProviderKind,
    key_provider_id: &'a [u8],
}

// TDREPORT_STRUCT.TDINFO (offset 512): ATTRIBUTES, XFAM, MRTD, then MRCONFIGID.
const TDREPORT_MR_CONFIG_ID: usize = 512 + 8 + 8 + 48;

/// Reads the local TDREPORT, so booting does not depend on the host QGS.
fn read_mr_config_id() -> Result<[u8; 48]> {
    let report = tdx_attest::get_report(&[0u8; 64]).context("Failed to get TDREPORT")?;
    report.0[TDREPORT_MR_CONFIG_ID..TDREPORT_MR_CONFIG_ID + 48]
        .try_into()
        .context("Failed to read mr_config_id")
}

fn read_mr_config_document() -> Result<String> {
    let path = host_shared_dir().join(SYS_CONFIG);
    let content = fs_err::read_to_string(path).context("Failed to read sys-config")?;
    let sys_config: SysConfig =
        serde_json::from_str(&content).context("Failed to parse sys-config")?;
    sys_config
        .mr_config_document()
        .context("mr_config is required")
}

fn read_snp_host_data() -> Result<[u8; 32]> {
    let attestation = Attestation::quote(&[0u8; 64]).context("Failed to get SNP report")?;
    let AttestationQuote::DstackAmdSevSnp(quote) = attestation.quote else {
        bail!("attestation mode is not AMD SEV-SNP");
    };
    let parsed = dstack_attest::amd_sev_snp::parse_unverified_amd_snp_report(&quote.report)
        .context("Failed to parse SNP report")?;
    Ok(parsed.host_data)
}

/// Verify the mr_config_id matches values observed locally by the guest.
///
/// Configuration ID format
/// The mr_config_id is a 48 bytes value in the following format:
/// The first byte is the version of the format.
/// When version is 1, the next 32 bytes are the compose hash.
/// When version is 2, the next 32 bytes are the keccak256 hash of the instance info.
/// Where the instance info is a concatenated bytes of the following fields:
/// - compose_hash: [u8; 32]
/// - app_id: [u8; 20]
/// - key_provider_type: u8 // 0: none, 1: local, 2: kms, 3: tpm
/// - key_provider_id: [u8] // KMS CA pubkey, local-sgx MR, or empty for none/tpm
pub fn verify_mr_config_id(
    compose_hash: &[u8; 32],
    gpu_policy_hash: &[u8; 32],
    init_script_hashes: &[Vec<u8>],
    app_id: &[u8; 20],
    instance_id: &[u8],
    key_provider: KeyProviderKind,
    key_provider_id: &[u8],
) -> Result<()> {
    let mode = detect_tee_variant().context("Failed to detect attestation mode")?;
    let local = LocalMrConfigValues {
        compose_hash,
        gpu_policy_hash,
        init_script_hashes,
        app_id,
        instance_id,
        key_provider,
        key_provider_id,
    };
    verify_mr_config_id_for_mode(mode, local)
}

fn verify_mr_config_id_for_mode(mode: TeeVariant, local: LocalMrConfigValues<'_>) -> Result<()> {
    match mode {
        TeeVariant::DstackAmdSevSnp => verify_snp_mr_config(local),
        // AWS PCR8 is computed by the guest from measured reality (MrConfig V2
        // in measure_app_info); there is no host-supplied claim to cross-check.
        // The key_provider_id pin is enforced by verify_key_provider_id.
        TeeVariant::DstackAwsNitroTpm => Ok(()),
        // Nitro Enclave binds the image through the signed NSM document and
        // the app ID through its runtime event. It has no TDX mr_config_id.
        TeeVariant::DstackNitroEnclave => Ok(()),
        _ => verify_tdx_mr_config_id(local),
    }
}

fn verify_tdx_mr_config_id(local: LocalMrConfigValues<'_>) -> Result<()> {
    let read_mr_config_id = read_mr_config_id().context("Failed to read mr_config_id")?;
    info!("mr_config_id: {}", hex::encode(read_mr_config_id));
    let mr_config_document = if read_mr_config_id[0] == 3 {
        Some(read_mr_config_document().context("Failed to read mr_config")?)
    } else {
        None
    };
    verify_tdx_mr_config_id_value(read_mr_config_id, mr_config_document.as_deref(), local)
}

fn verify_tdx_mr_config_id_value(
    read_mr_config_id: [u8; 48],
    mr_config_document: Option<&str>,
    local: LocalMrConfigValues<'_>,
) -> Result<()> {
    if read_mr_config_id == [0u8; 48] {
        return Ok(());
    }
    let expected_mr_config_id = match read_mr_config_id[0] {
        1 => MrConfig::V1 {
            compose_hash: local.compose_hash,
        }
        .to_mr_config_id(),
        2 => MrConfig::V2 {
            compose_hash: local.compose_hash,
            app_id: local.app_id,
            key_provider: local.key_provider,
            key_provider_id: local.key_provider_id,
        }
        .to_mr_config_id(),
        3 => {
            let mr_config_document =
                mr_config_document.context("mr_config is required for TDX MR_CONFIG_ID v3")?;
            verify_mr_config_v3_document(mr_config_document, local)?;
            MrConfigV3::tdx_mr_config_id_from_document(mr_config_document)
        }
        _ => bail!("Invalid mr_config_id version"),
    };
    if expected_mr_config_id != read_mr_config_id {
        bail!("Invalid mr_config_id");
    }
    Ok(())
}

fn verify_snp_mr_config(local: LocalMrConfigValues<'_>) -> Result<()> {
    let mr_config_document = read_mr_config_document().context("Failed to read SNP mr_config")?;
    verify_mr_config_v3_document(&mr_config_document, local)?;
    let read_host_data = read_snp_host_data().context("Failed to read SNP HOST_DATA")?;
    info!("snp host_data: {}", hex::encode(read_host_data));
    if MrConfigV3::snp_host_data_from_document(&mr_config_document) != read_host_data {
        bail!("Invalid SNP HOST_DATA");
    }
    Ok(())
}

fn verify_mr_config_v3_document(
    mr_config_document: &str,
    local: LocalMrConfigValues<'_>,
) -> Result<MrConfigV3> {
    let mr_config =
        MrConfigV3::from_document(mr_config_document).context("Invalid mr_config document")?;
    if mr_config.version != 3 {
        bail!("mr_config version must be 3");
    }
    if mr_config.compose_hash.as_slice() != local.compose_hash {
        bail!("Invalid mr_config compose_hash");
    }
    if let Some(declared_gpu_policy_hash) = mr_config.gpu_policy_hash.as_deref() {
        if declared_gpu_policy_hash != local.gpu_policy_hash {
            bail!("Invalid mr_config gpu_policy_hash");
        }
    }
    if let Some(init_script_hashes) = mr_config.init_script_hashes.as_deref() {
        if init_script_hashes != local.init_script_hashes {
            bail!("Invalid mr_config init_script_hashes");
        }
    }
    if let Some(app_id) = mr_config.app_id.as_deref() {
        if app_id != local.app_id {
            bail!("Invalid mr_config app_id");
        }
    }
    // Absent means empty: a relying party cannot tell an omitted instance_id
    // from `no_instance_id`, so it must not skip the check.
    if mr_config.instance_id.as_deref().unwrap_or_default() != local.instance_id {
        bail!("Invalid mr_config instance_id");
    }
    if mr_config.key_provider != local.key_provider {
        bail!("Invalid mr_config key_provider");
    }
    if let Some(key_provider_id) = mr_config.key_provider_id.as_deref() {
        if key_provider_id != local.key_provider_id {
            bail!("Invalid mr_config key_provider_id");
        }
    }
    Ok(mr_config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tdx_mr_config_id_v1_accepts_expected_value() {
        let compose_hash = [0x11u8; 32];
        let mr_config = MrConfig::V1 {
            compose_hash: &compose_hash,
        };
        assert_eq!(mr_config.to_mr_config_id()[0], 1);
    }

    #[test]
    fn tdx_mr_config_id_v3_accepts_document_value() -> Result<()> {
        let compose_hash = [0x22u8; 32];
        let gpu_policy_hash = [0x55u8; 32];
        let app_id = [0x11u8; 20];
        let instance_id = [0x44u8; 20];
        let key_provider_id = [0x33u8; 32];
        let mr_config = MrConfigV3::new(
            app_id.to_vec(),
            compose_hash.to_vec(),
            Some(gpu_policy_hash.to_vec()),
            KeyProviderKind::Kms,
            key_provider_id.to_vec(),
            instance_id.to_vec(),
        );
        let document = mr_config.to_canonical_json();
        let local = LocalMrConfigValues {
            compose_hash: &compose_hash,
            gpu_policy_hash: &gpu_policy_hash,
            init_script_hashes: &[],
            app_id: &app_id,
            instance_id: &instance_id,
            key_provider: KeyProviderKind::Kms,
            key_provider_id: &key_provider_id,
        };

        verify_tdx_mr_config_id_value(mr_config.to_tdx_mr_config_id(), Some(&document), local)
    }

    #[test]
    fn mr_config_v3_document_must_match_expected_app_info() {
        let compose_hash = [0x22u8; 32];
        let gpu_policy_hash = [0x55u8; 32];
        let app_id = [0x11u8; 20];
        let instance_id = [0x44u8; 20];
        let key_provider_id = [0x33u8; 32];
        let document = MrConfigV3::new(
            app_id.to_vec(),
            compose_hash.to_vec(),
            Some(gpu_policy_hash.to_vec()),
            KeyProviderKind::Kms,
            key_provider_id.to_vec(),
            instance_id.to_vec(),
        )
        .to_canonical_json();
        let wrong_app_id = [0x12u8; 20];
        let local = LocalMrConfigValues {
            compose_hash: &compose_hash,
            gpu_policy_hash: &gpu_policy_hash,
            init_script_hashes: &[],
            app_id: &wrong_app_id,
            instance_id: &instance_id,
            key_provider: KeyProviderKind::Kms,
            key_provider_id: &key_provider_id,
        };

        match verify_mr_config_v3_document(&document, local) {
            Ok(_) => panic!("mismatched app_id must reject"),
            Err(err) => assert!(err.to_string().contains("Invalid mr_config app_id")),
        }
    }

    #[test]
    fn mr_config_v3_skips_app_id_check_when_field_is_missing() -> Result<()> {
        let compose_hash = [0x22u8; 32];
        let gpu_policy_hash = [0x55u8; 32];
        let app_id = [0x11u8; 20];
        let instance_id = [0x44u8; 20];
        let key_provider_id = [0x33u8; 32];
        let document = MrConfigV3::new(
            Vec::new(),
            compose_hash.to_vec(),
            Some(gpu_policy_hash.to_vec()),
            KeyProviderKind::Kms,
            key_provider_id.to_vec(),
            instance_id.to_vec(),
        )
        .to_canonical_json();
        let local = LocalMrConfigValues {
            compose_hash: &compose_hash,
            gpu_policy_hash: &gpu_policy_hash,
            init_script_hashes: &[],
            app_id: &app_id,
            instance_id: &instance_id,
            key_provider: KeyProviderKind::Kms,
            key_provider_id: &key_provider_id,
        };

        verify_mr_config_v3_document(&document, local)?;
        Ok(())
    }

    #[test]
    fn mr_config_v3_treats_missing_instance_id_as_empty() {
        let compose_hash = [0x22u8; 32];
        let app_id = [0x11u8; 20];
        let document = MrConfigV3::new(
            app_id.to_vec(),
            compose_hash.to_vec(),
            None,
            KeyProviderKind::Kms,
            Vec::new(),
            Vec::new(),
        )
        .to_canonical_json();
        let local = |instance_id| LocalMrConfigValues {
            compose_hash: &compose_hash,
            gpu_policy_hash: &[0x55u8; 32],
            init_script_hashes: &[],
            app_id: &app_id,
            instance_id,
            key_provider: KeyProviderKind::Kms,
            key_provider_id: &[],
        };

        assert!(verify_mr_config_v3_document(&document, local(&[0x44u8; 20])).is_err());
        assert!(verify_mr_config_v3_document(&document, local(&[])).is_ok());
    }

    #[test]
    fn mr_config_v3_document_must_match_expected_gpu_policy_hash() {
        let compose_hash = [0x22u8; 32];
        let gpu_policy_hash = [0x55u8; 32];
        let app_id = [0x11u8; 20];
        let instance_id = [0x44u8; 20];
        let key_provider_id = [0x33u8; 32];
        let document = MrConfigV3::new(
            app_id.to_vec(),
            compose_hash.to_vec(),
            Some(gpu_policy_hash.to_vec()),
            KeyProviderKind::Kms,
            key_provider_id.to_vec(),
            instance_id.to_vec(),
        )
        .to_canonical_json();
        let wrong_gpu_policy_hash = [0x56u8; 32];
        let local = LocalMrConfigValues {
            compose_hash: &compose_hash,
            gpu_policy_hash: &wrong_gpu_policy_hash,
            init_script_hashes: &[],
            app_id: &app_id,
            instance_id: &instance_id,
            key_provider: KeyProviderKind::Kms,
            key_provider_id: &key_provider_id,
        };

        match verify_mr_config_v3_document(&document, local) {
            Ok(_) => panic!("mismatched gpu_policy_hash must reject"),
            Err(err) => assert!(err
                .to_string()
                .contains("Invalid mr_config gpu_policy_hash")),
        }
    }

    #[test]
    fn mr_config_v3_skips_gpu_policy_hash_check_when_field_is_missing() -> Result<()> {
        let compose_hash = [0x22u8; 32];
        let actual_gpu_policy_hash = [0x55u8; 32];
        let app_id = [0x11u8; 20];
        let instance_id = [0x44u8; 20];
        let key_provider_id = [0x33u8; 32];
        let mr_config = MrConfigV3::new(
            app_id.to_vec(),
            compose_hash.to_vec(),
            None,
            KeyProviderKind::Kms,
            key_provider_id.to_vec(),
            instance_id.to_vec(),
        );
        let document = mr_config.to_canonical_json();
        let local = LocalMrConfigValues {
            compose_hash: &compose_hash,
            gpu_policy_hash: &actual_gpu_policy_hash,
            init_script_hashes: &[],
            app_id: &app_id,
            instance_id: &instance_id,
            key_provider: KeyProviderKind::Kms,
            key_provider_id: &key_provider_id,
        };

        verify_tdx_mr_config_id_value(mr_config.to_tdx_mr_config_id(), Some(&document), local)
    }

    #[test]
    fn mr_config_v3_document_rejects_mismatched_init_script_hashes() {
        let compose_hash = [0x22u8; 32];
        let gpu_policy_hash = [0x55u8; 32];
        let app_id = [0x11u8; 20];
        let instance_id = [0x44u8; 20];
        let declared_hashes = vec![vec![0xaau8; 32]];
        let actual_hashes = vec![vec![0xbbu8; 32]];
        let document = MrConfigV3::new(
            app_id.to_vec(),
            compose_hash.to_vec(),
            None,
            KeyProviderKind::None,
            Vec::new(),
            instance_id.to_vec(),
        )
        .with_init_script_hashes(declared_hashes)
        .to_canonical_json();
        let local = LocalMrConfigValues {
            compose_hash: &compose_hash,
            gpu_policy_hash: &gpu_policy_hash,
            init_script_hashes: &actual_hashes,
            app_id: &app_id,
            instance_id: &instance_id,
            key_provider: KeyProviderKind::None,
            key_provider_id: &[],
        };

        assert!(verify_mr_config_v3_document(&document, local)
            .unwrap_err()
            .to_string()
            .contains("Invalid mr_config init_script_hashes"));
    }

    #[test]
    fn mr_config_v3_document_skips_init_script_check_when_field_is_missing() {
        let compose_hash = [0x22u8; 32];
        let gpu_policy_hash = [0x55u8; 32];
        let app_id = [0x11u8; 20];
        let instance_id = [0x44u8; 20];
        let mut document = serde_json::to_value(MrConfigV3::new(
            app_id.to_vec(),
            compose_hash.to_vec(),
            None,
            KeyProviderKind::None,
            Vec::new(),
            instance_id.to_vec(),
        ))
        .unwrap();
        document
            .as_object_mut()
            .unwrap()
            .remove("init_script_hashes");
        let local_without_scripts = LocalMrConfigValues {
            compose_hash: &compose_hash,
            gpu_policy_hash: &gpu_policy_hash,
            init_script_hashes: &[],
            app_id: &app_id,
            instance_id: &instance_id,
            key_provider: KeyProviderKind::None,
            key_provider_id: &[],
        };

        verify_mr_config_v3_document(&document.to_string(), local_without_scripts).unwrap();

        let actual_hashes = vec![vec![0xaau8; 32]];
        let local_with_script = LocalMrConfigValues {
            init_script_hashes: &actual_hashes,
            ..local_without_scripts
        };
        verify_mr_config_v3_document(&document.to_string(), local_with_script).unwrap();
    }

    #[test]
    fn nitro_enclave_does_not_require_tdx_mr_config() -> Result<()> {
        let compose_hash = [0u8; 32];
        let gpu_policy_hash = [0u8; 32];
        let app_id = [0u8; 20];
        let instance_id = [0u8; 20];
        let local = LocalMrConfigValues {
            compose_hash: &compose_hash,
            gpu_policy_hash: &gpu_policy_hash,
            init_script_hashes: &[],
            app_id: &app_id,
            instance_id: &instance_id,
            key_provider: KeyProviderKind::None,
            key_provider_id: &[],
        };

        verify_mr_config_id_for_mode(TeeVariant::DstackNitroEnclave, local)
    }
}
