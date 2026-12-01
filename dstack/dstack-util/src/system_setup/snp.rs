// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use anyhow::{bail, Context, Result};
use dstack_types::{KeyProviderKind, SnpSealingParameters};
use zeroize::Zeroizing;

use super::{detect_tee_variant, AppInfo, Stage0, TeeVariant};

const SEALING_VERSION: u32 = 1;

fn parameters_for_boot(
    stored: Option<SnpSealingParameters>,
    disk_initialized: bool,
    initial_tcb: impl FnOnce() -> Result<u64>,
) -> Result<SnpSealingParameters> {
    // A new disk is always sealed to the running TCB: stored values are
    // host-supplied, and an older TCB would stay able to derive the key.
    if disk_initialized {
        let parameters =
            stored.context("snp sealing parameters are missing for an existing encrypted disk")?;
        if parameters.version != SEALING_VERSION {
            bail!(
                "unsupported SNP sealing parameter version: {}",
                parameters.version
            );
        }
        return Ok(parameters);
    }
    Ok(SnpSealingParameters {
        version: SEALING_VERSION,
        tcb_version: initial_tcb()?,
    })
}

impl Stage0<'_> {
    pub(super) async fn get_snp_seed(&self, app_info: &mut AppInfo) -> Result<Zeroizing<[u8; 32]>> {
        if detect_tee_variant()? != TeeVariant::DstackAmdSevSnp {
            bail!("the SEV-SNP key provider requires an AMD SEV-SNP guest");
        }
        // HOST_DATA is host-supplied. The measured OS must validate its binding
        // to the actual app/config before deriving or using a sealing seed.
        self.verify_app_config(app_info, KeyProviderKind::SevSnp, &[], None)?;
        let disk_initialized = self.sealed_disk_initialized(KeyProviderKind::SevSnp)?;
        let parameters = parameters_for_boot(
            app_info.instance_info.snp_sealing,
            disk_initialized,
            sev_snp_attest::sealing::initial_tcb_version,
        )?;
        app_info.instance_info.snp_sealing = Some(parameters);

        // An existing disk reuses the stored parameters, so only a new disk
        // has to persist them. They are public derivation metadata.
        if !disk_initialized {
            self.persist_sealing_parameters(KeyProviderKind::SevSnp, &app_info.instance_info)
                .await?;
        }
        sev_snp_attest::sealing::derive_sealing_seed(parameters.tcb_version)
            .context("failed to derive SNP sealing seed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_initial_tcb_on_later_boots() {
        let stored = SnpSealingParameters {
            version: 1,
            tcb_version: 0x0101,
        };
        let actual =
            parameters_for_boot(Some(stored), true, || panic!("must not select a new TCB"));
        assert_eq!(actual.unwrap(), stored);
    }

    #[test]
    fn initializes_only_a_new_disk() {
        let host_supplied = SnpSealingParameters {
            version: 1,
            tcb_version: 0,
        };
        let parameters = parameters_for_boot(Some(host_supplied), false, || Ok(0x0202)).unwrap();
        assert_eq!(
            parameters,
            SnpSealingParameters {
                version: 1,
                tcb_version: 0x0202
            }
        );
        assert!(
            parameters_for_boot(None, true, || panic!("must not replace missing metadata"))
                .is_err()
        );
    }

    #[test]
    fn rejects_unknown_policy_and_derivation_errors() {
        let stored = SnpSealingParameters {
            version: 2,
            tcb_version: 1,
        };
        assert!(parameters_for_boot(Some(stored), true, || panic!(
            "must not replace unknown policy"
        ))
        .is_err());
        assert!(parameters_for_boot(None, false, || bail!("unsupported platform")).is_err());
    }
}
