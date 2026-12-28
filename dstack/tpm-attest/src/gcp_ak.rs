// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! GCP vTPM pre-provisioned AK loading
//!
//! This module provides native Rust implementation for loading GCP's
//! pre-provisioned Attestation Key without C library dependencies.

use std::str::FromStr;

use anyhow::{Context as _, Result};
use tracing::debug;

use crate::{PcrSelection, PcrValue, TpmEventLog, TpmQuote};
use tpm2::{tpm_rh, TpmAlgId, TpmContext, TpmlPcrSelection};

/// GCP vTPM NV indices for pre-provisioned AK
pub mod gcp_nv_index {
    /// RSA AK certificate (DER format)
    pub const AK_RSA_CERT: u32 = 0x01C10000;
    /// RSA AK template (TPM2B_PUBLIC format)
    pub const AK_RSA_TEMPLATE: u32 = 0x01C10001;
    /// ECC AK certificate (DER format)
    pub const AK_ECC_CERT: u32 = 0x01C10002;
    /// ECC AK template (TPM2B_PUBLIC format)
    pub const AK_ECC_TEMPLATE: u32 = 0x01C10003;
}

/// Loaded AK information
pub struct LoadedAk {
    pub context: TpmContext,
    pub handle: u32,
    pub cert_nv_index: u32,
    /// Marshaled TPMT_PUBLIC public area of the AK.
    ///
    /// Derived deterministically from the per-instance Endorsement seed, so it is
    /// stable across reboot/stop-start but fresh on a disk clone. Unlike the AK
    /// certificate it carries no serial/validity/signature, so it is immune to
    /// certificate re-issuance.
    pub pub_area: Vec<u8>,
}

/// Load GCP pre-provisioned ECC AK
///
/// This function:
/// 1. Reads the AK template from NV index 0x01C10003
/// 2. Creates a primary key under Endorsement hierarchy with the template
/// 3. TPM deterministically recreates the same key pair (same template + same parent)
pub fn load_gcp_ak_ecc(tcti_path: Option<&str>) -> Result<LoadedAk> {
    load_ak_ecc(TpmContext::new(tcti_path)?)
}

fn load_ak_ecc(mut context: TpmContext) -> Result<LoadedAk> {
    debug!("loading GCP pre-provisioned ECC AK...");

    // Read AK template from NV
    let template_bytes = context
        .nv_read(gcp_nv_index::AK_ECC_TEMPLATE)?
        .ok_or_else(|| anyhow::anyhow!("ECC AK template not found at NV 0x01C10003"))?;

    debug!(
        "read ECC AK template from NV: {} bytes",
        template_bytes.len()
    );

    // Create primary key under Endorsement hierarchy
    let (handle, pub_area) =
        context.create_primary_from_template(tpm_rh::ENDORSEMENT, &template_bytes)?;

    debug!(
        "✓ successfully loaded GCP pre-provisioned ECC AK (handle: 0x{:08x})",
        handle
    );

    Ok(LoadedAk {
        context,
        handle,
        cert_nv_index: gcp_nv_index::AK_ECC_CERT,
        pub_area,
    })
}

/// Load GCP pre-provisioned RSA AK
///
/// This function:
/// 1. Reads the AK template from NV index 0x01C10001
/// 2. Creates a primary key under Endorsement hierarchy with the template
/// 3. TPM deterministically recreates the same key pair (same template + same parent)
pub fn load_gcp_ak_rsa(tcti_path: Option<&str>) -> Result<LoadedAk> {
    load_ak_rsa(TpmContext::new(tcti_path)?)
}

fn load_ak_rsa(mut context: TpmContext) -> Result<LoadedAk> {
    debug!("loading GCP pre-provisioned RSA AK...");

    // Read AK template from NV
    let template_bytes = context
        .nv_read(gcp_nv_index::AK_RSA_TEMPLATE)?
        .ok_or_else(|| anyhow::anyhow!("RSA AK template not found at NV 0x01C10001"))?;

    debug!(
        "read RSA AK template from NV: {} bytes",
        template_bytes.len()
    );

    // Create primary key under Endorsement hierarchy
    let (handle, pub_area) =
        context.create_primary_from_template(tpm_rh::ENDORSEMENT, &template_bytes)?;

    debug!(
        "✓ successfully loaded GCP pre-provisioned RSA AK (handle: 0x{:08x})",
        handle
    );

    Ok(LoadedAk {
        context,
        handle,
        cert_nv_index: gcp_nv_index::AK_RSA_CERT,
        pub_area,
    })
}

/// Load the AK that identifies this VM: the ECC AK, or the RSA AK on a vTPM that
/// has no ECC AK.
///
/// Unlike for a quote, the RSA AK must not stand in for an ECC AK that fails to
/// load. The instance id is derived from this key and the disk key from the
/// instance id, so a disk encrypted in such a boot would stay locked in every
/// boot that loads the ECC AK.
pub fn load_gcp_identity_ak(mut context: TpmContext) -> Result<LoadedAk> {
    if context.nv_exists(gcp_nv_index::AK_ECC_TEMPLATE)? {
        load_ak_ecc(context).context("failed to load ECC AK")
    } else {
        load_ak_rsa(context).context("failed to load RSA AK")
    }
}

/// Key algorithm preference for quote generation
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    /// Prefer ECC, fallback to RSA
    Auto,
    /// Use ECC only (fails if not available)
    Ecc,
    /// Use RSA only (fails if not available)
    Rsa,
}

impl FromStr for KeyAlgorithm {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.to_lowercase().as_str() {
            "auto" => Ok(KeyAlgorithm::Auto),
            "ecc" | "ecdsa" => Ok(KeyAlgorithm::Ecc),
            "rsa" | "rsassa" => Ok(KeyAlgorithm::Rsa),
            _ => anyhow::bail!("invalid key algorithm: {s}. Use 'auto', 'ecc', or 'rsa'"),
        }
    }
}

/// Generate a TPM quote using GCP pre-provisioned AK (prefers ECC)
pub fn create_quote_with_gcp_ak(
    tcti_path: Option<&str>,
    qualifying_data: &[u8; 32],
    pcr_selection: &PcrSelection,
) -> Result<TpmQuote> {
    create_quote_with_gcp_ak_algo(
        tcti_path,
        qualifying_data,
        pcr_selection,
        KeyAlgorithm::Auto,
    )
}

/// Generate a TPM quote using GCP pre-provisioned AK with manual algorithm selection
pub fn create_quote_with_gcp_ak_algo(
    tcti_path: Option<&str>,
    qualifying_data: &[u8; 32],
    pcr_selection: &PcrSelection,
    key_algo: KeyAlgorithm,
) -> Result<TpmQuote> {
    let platform = dstack_types::Platform::detect().context("Unsupported platform")?;

    debug!("generating TPM quote with GCP pre-provisioned AK...");

    // Load GCP pre-provisioned AK based on algorithm preference
    let mut loaded_ak = match key_algo {
        KeyAlgorithm::Auto => {
            // Try ECC first (better performance), fallback to RSA
            match load_gcp_ak_ecc(tcti_path) {
                Ok(ak) => {
                    debug!("✓ using ECC AK for quote");
                    ak
                }
                Err(e) => {
                    debug!("ECC AK not available, falling back to RSA: {e}");
                    let ak = load_gcp_ak_rsa(tcti_path)?;
                    debug!("✓ using RSA AK for quote");
                    ak
                }
            }
        }
        KeyAlgorithm::Ecc => {
            let ak = load_gcp_ak_ecc(tcti_path).context(
                "failed to load ECC AK (use --key-algo=rsa or --key-algo=auto for fallback)",
            )?;
            debug!("✓ using ECC AK for quote");
            ak
        }
        KeyAlgorithm::Rsa => {
            let ak = load_gcp_ak_rsa(tcti_path).context("failed to load RSA AK")?;
            debug!("✓ using RSA AK for quote");
            ak
        }
    };

    // Convert hash algorithm
    let hash_alg = match pcr_selection.bank.as_str() {
        "sha256" => TpmAlgId::Sha256,
        "sha384" => TpmAlgId::Sha384,
        "sha512" => TpmAlgId::Sha512,
        _ => anyhow::bail!(
            "unsupported hash algorithm: {bank}",
            bank = pcr_selection.bank
        ),
    };

    // Build PCR selection
    let tpm_pcr_selection = TpmlPcrSelection::single(hash_alg, &pcr_selection.pcrs);

    // Generate quote
    debug!("calling TPM Quote command...");
    let (message, signature) =
        loaded_ak
            .context
            .quote(loaded_ak.handle, qualifying_data, &tpm_pcr_selection)?;

    debug!("✓ quote generated successfully");

    // Read PCR values
    let pcr_values_raw = loaded_ak.context.pcr_read(&tpm_pcr_selection)?;
    let pcr_values: Vec<PcrValue> = pcr_values_raw
        .into_iter()
        .map(|(index, value)| PcrValue {
            index,
            algorithm: pcr_selection.bank.clone(),
            value,
        })
        .collect();

    // Read AK certificate from NV
    let ak_cert = loaded_ak
        .context
        .nv_read(loaded_ak.cert_nv_index)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "AK certificate not found at NV 0x{:08x}",
                loaded_ak.cert_nv_index
            )
        })?;

    debug!(
        "✓ AK certificate read from NV 0x{:08x}: {} bytes",
        loaded_ak.cert_nv_index,
        ak_cert.len()
    );

    // Flush the AK handle
    let _ = loaded_ak.context.flush_context(loaded_ak.handle);

    let event_log = TpmEventLog::from_kernel_file()
        .context("Failed to read TPM event log")?
        .events;

    Ok(TpmQuote {
        message,
        signature,
        pcr_values,
        ak_cert,
        platform,
        event_log,
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read, Write};

    use tpm2::{
        CommandBuffer, Marshal as _, Tpm2bNvPublic, TpmCc, TpmResponse, TpmSt, TpmaNv, TpmsNvPublic,
    };

    use super::gcp_nv_index::{AK_ECC_TEMPLATE, AK_RSA_TEMPLATE};
    use super::*;

    const BOTH: &[u32] = &[AK_ECC_TEMPLATE, AK_RSA_TEMPLATE];

    /// A vTPM with these AK templates. The content of a template is its NV
    /// index, and so is the public area of the AK created from it.
    struct Vtpm {
        templates: &'static [u32],
        /// The command it refuses for the ECC AK.
        refused: Option<TpmCc>,
        response: Cursor<Vec<u8>>,
    }

    impl Vtpm {
        fn execute(&self, command: &[u8]) -> TpmResponse {
            let error = |response_code| TpmResponse {
                tag: TpmSt::NoSessions,
                response_code,
                data: vec![],
            };
            let is = |code: TpmCc| command[6..10] == code.to_u32().to_be_bytes();
            let names = |index: &&u32| command.windows(4).any(|word| word == index.to_be_bytes());
            let Some(&index) = self.templates.iter().find(names) else {
                return error(0x18b); // TPM_RC_HANDLE for handle 1
            };
            if index == AK_ECC_TEMPLATE && self.refused.is_some_and(is) {
                return error(0x902); // TPM_RC_OBJECT_MEMORY
            }
            let mut data = CommandBuffer::new();
            if is(TpmCc::NvReadPublic) {
                let nv_public = TpmsNvPublic::new(index, 4, TpmaNv(TpmaNv::WRITTEN));
                Tpm2bNvPublic { nv_public }.marshal(&mut data);
                data.put_tpm2b(b"name");
            } else {
                if is(TpmCc::CreatePrimary) {
                    data.put_u32(0x8000_0000); // the handle of the key
                }
                data.put_u32(6); // the size of the parameters
                data.put_tpm2b(&index.to_be_bytes());
            }
            TpmResponse {
                tag: TpmSt::Sessions,
                response_code: 0,
                data: data.into_vec(),
            }
        }
    }

    impl Write for Vtpm {
        fn write(&mut self, command: &[u8]) -> std::io::Result<usize> {
            self.response = Cursor::new(self.execute(command).to_bytes());
            Ok(command.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Read for Vtpm {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.response.read(buf)
        }
    }

    fn identity(templates: &'static [u32], refused: Option<TpmCc>) -> Result<Vec<u8>> {
        let vtpm = Vtpm {
            templates,
            refused,
            response: Cursor::default(),
        };
        let ak = load_gcp_identity_ak(TpmContext::from_stream(vtpm, "vtpm"))?;
        Ok(ak.pub_area)
    }

    #[test]
    fn the_rsa_ak_identifies_only_a_vtpm_without_an_ecc_ak() {
        let ecc = identity(BOTH, None).unwrap();
        assert_eq!(ecc, AK_ECC_TEMPLATE.to_be_bytes());
        let rsa = identity(&[AK_RSA_TEMPLATE], None).unwrap();
        assert_eq!(rsa, AK_RSA_TEMPLATE.to_be_bytes());
    }

    #[test]
    fn the_rsa_ak_does_not_replace_a_failing_ecc_ak() {
        let err = identity(BOTH, Some(TpmCc::CreatePrimary)).unwrap_err();
        assert!(format!("{err:#}").contains("902"), "{err:#}");
        assert!(identity(BOTH, Some(TpmCc::NvRead)).is_err());
    }
}
