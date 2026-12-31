// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use anyhow::{bail, Context, Result};
use dstack_types::KeyProviderKind;
use zeroize::Zeroizing;

use super::{detect_tee_variant, AppInfo, Stage0, TeeVariant};

impl Stage0<'_> {
    pub(super) fn get_snp_seed(&self, app_info: &AppInfo) -> Result<Zeroizing<[u8; 32]>> {
        if detect_tee_variant()? != TeeVariant::DstackAmdSevSnp {
            bail!("the SEV-SNP key provider requires an AMD SEV-SNP guest");
        }
        // HOST_DATA is host-supplied. The measured OS must validate its binding
        // to the actual app/config before deriving or using a sealing seed.
        self.verify_app_config(app_info, KeyProviderKind::SevSnp, &[], None)?;
        self.require_encrypted_storage(KeyProviderKind::SevSnp)?;
        sev_snp_attest::sealing::derive_sealing_seed().context("failed to derive SNP sealing seed")
    }
}
