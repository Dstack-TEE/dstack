// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use anyhow::{bail, Context, Result};
use dstack_types::KeyProviderKind;
use zeroize::Zeroizing;

use super::{detect_tee_variant, AppInfo, Stage0, TeeVariant};

impl Stage0<'_> {
    /// Must run after `boot-mr-done` and before any later RTMR3 event: the seed
    /// is bound to RTMR3 as it stands at that point.
    pub(super) fn get_tdx_seal_seed(&self, app_info: &AppInfo) -> Result<Zeroizing<[u8; 32]>> {
        if detect_tee_variant()? != TeeVariant::DstackTdx {
            bail!("the tdx-seal key provider requires a dstack TDX guest");
        }
        self.verify_app_config(app_info, KeyProviderKind::TdxSeal, &[], None)?;
        self.require_encrypted_storage(KeyProviderKind::TdxSeal)?;
        tdx_attest::sealing::derive_sealing_seed().context("failed to derive TDX sealing seed")
    }
}
