// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use anyhow::{bail, Context, Result};
use dstack_types::{KeyProviderKind, TdxSealingParameters};
use tdx_attest::sealing::SealingSvns;
use zeroize::Zeroizing;

use super::{detect_tee_variant, AppInfo, Stage0, TeeVariant};

const SEALING_VERSION: u32 = 1;

fn parameters_for_boot(
    stored: Option<TdxSealingParameters>,
    disk_initialized: bool,
    initial_svns: impl FnOnce() -> Result<SealingSvns>,
) -> Result<TdxSealingParameters> {
    // A new disk is always sealed to the running TCB: stored values are
    // host-supplied, and an older TCB would stay able to derive the key.
    if disk_initialized {
        let parameters =
            stored.context("tdx sealing parameters are missing for an existing encrypted disk")?;
        if parameters.version != SEALING_VERSION {
            bail!(
                "unsupported TDX sealing parameter version: {}",
                parameters.version
            );
        }
        return Ok(parameters);
    }
    let svns = initial_svns()?;
    Ok(TdxSealingParameters {
        version: SEALING_VERSION,
        cpusvn: svns.cpusvn,
        tee_tcb_svn: svns.tee_tcb_svn,
    })
}

impl Stage0<'_> {
    /// Must run after `boot-mr-done` and before any later RTMR3 event: the seed
    /// is bound to RTMR3 as it stands at that point.
    pub(super) async fn get_tdx_seal_seed(
        &self,
        app_info: &mut AppInfo,
    ) -> Result<Zeroizing<[u8; 32]>> {
        if detect_tee_variant()? != TeeVariant::DstackTdx {
            bail!("the tdx-seal key provider requires a dstack TDX guest");
        }
        self.verify_app_config(app_info, KeyProviderKind::TdxSeal, &[], None)?;
        let disk_initialized = self.sealed_disk_initialized(KeyProviderKind::TdxSeal)?;
        let parameters = parameters_for_boot(
            app_info.instance_info.tdx_sealing,
            disk_initialized,
            tdx_attest::sealing::current_svns,
        )?;
        app_info.instance_info.tdx_sealing = Some(parameters);

        // An existing disk reuses the stored parameters, so only a new disk
        // has to persist them. They are public derivation metadata.
        if !disk_initialized {
            self.persist_sealing_parameters(KeyProviderKind::TdxSeal, &app_info.instance_info)
                .await?;
        }
        tdx_attest::sealing::derive_sealing_seed(&SealingSvns {
            cpusvn: parameters.cpusvn,
            tee_tcb_svn: parameters.tee_tcb_svn,
        })
        .context("failed to derive TDX sealing seed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SVNS: SealingSvns = SealingSvns {
        cpusvn: [8; 16],
        tee_tcb_svn: [9; 16],
    };

    #[test]
    fn preserves_initial_svns_on_later_boots() {
        let stored = TdxSealingParameters {
            version: 1,
            cpusvn: [1; 16],
            tee_tcb_svn: [2; 16],
        };
        let actual = parameters_for_boot(Some(stored), true, || panic!("must not select new SVNs"));
        assert_eq!(actual.unwrap(), stored);
    }

    #[test]
    fn initializes_only_a_new_disk() {
        let host_supplied = TdxSealingParameters {
            version: 1,
            cpusvn: [0; 16],
            tee_tcb_svn: [0; 16],
        };
        let parameters = parameters_for_boot(Some(host_supplied), false, || Ok(SVNS)).unwrap();
        assert_eq!(
            parameters,
            TdxSealingParameters {
                version: 1,
                cpusvn: SVNS.cpusvn,
                tee_tcb_svn: SVNS.tee_tcb_svn,
            }
        );
        assert!(
            parameters_for_boot(None, true, || panic!("must not replace missing metadata"))
                .is_err()
        );
    }

    #[test]
    fn rejects_unknown_versions() {
        let stored = TdxSealingParameters {
            version: 2,
            cpusvn: [0; 16],
            tee_tcb_svn: [0; 16],
        };
        assert!(parameters_for_boot(Some(stored), true, || panic!(
            "must not replace unknown policy"
        ))
        .is_err());
    }
}
