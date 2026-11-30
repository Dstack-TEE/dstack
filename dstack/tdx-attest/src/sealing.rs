// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! Local sealing with `TDG.MR.KEY.GET` and a fixed TD identity policy.
//!
//! The policy only selects fields the TDX module mixes into the key. Module
//! 2.0.18 accepts the MRCONFIGID and MROWNERCONFIG policy bits but leaves the
//! key unchanged, so they are not selected. The app identity is bound through
//! RTMR3 instead, which holds the app id, compose hash and instance id when
//! the seed is derived.

use anyhow::{bail, Context, Result};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

pub const SVN_SIZE: usize = 16;

const SEAL_KEY: u16 = 0;
// 128-bit keys only, so a module that adds 256-bit keys keeps the same key.
const KEY_SIZE_128: u8 = 1;
const KEY_SIZE_BYTES: usize = 16;
// MRTD, MROWNER and RTMR0-3.
const KEY_POLICY: u64 = 0b11 | (0xf << 32);
// Every ATTRIBUTES bit the ABI defines and every XSAVE component.
const ATTRIBUTES_MASK: u64 = 0xc000_0000_f803_0071;
const XFAM_MASK: u64 = 0x7_ffff;
const SALT: &[u8; 32] = b"dstack-tdx-seal-key-provider-v1\0";
const SEED_INFO: &[u8] = b"dstack-tdx-seal-seed-v1";

// TUD and TUP (debug and profiling) and MIGRATABLE.
const ATTR_UNSEALABLE: u64 = 0xffff | 1 << 29;
const REPORT_CPUSVN: usize = 16;
const REPORT_TEE_TCB_SVN: usize = 256 + 8;
const REPORT_ATTRIBUTES: usize = 512;

/// The SVNs of the TCB a seed is derived for. Requesting an older TCB is
/// allowed, so a seed survives microcode updates. A TDX module update may still
/// change it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealingSvns {
    pub cpusvn: [u8; SVN_SIZE],
    pub tee_tcb_svn: [u8; SVN_SIZE],
}

fn key_request(svns: &SealingSvns) -> [u8; 128] {
    let mut request = [0u8; 128];
    request[0..2].copy_from_slice(&SEAL_KEY.to_le_bytes());
    request[3] = KEY_SIZE_128;
    request[8..16].copy_from_slice(&KEY_POLICY.to_le_bytes());
    request[16..24].copy_from_slice(&ATTRIBUTES_MASK.to_le_bytes());
    request[24..32].copy_from_slice(&XFAM_MASK.to_le_bytes());
    request[32..48].copy_from_slice(&svns.cpusvn);
    request[48..64].copy_from_slice(&svns.tee_tcb_svn);
    request[70..102].copy_from_slice(SALT);
    request
}

fn report_svns(report: &[u8; 1024]) -> Result<SealingSvns> {
    let attributes = u64::from_le_bytes(
        report[REPORT_ATTRIBUTES..REPORT_ATTRIBUTES + 8]
            .try_into()
            .context("invalid TD attributes")?,
    );
    if attributes & ATTR_UNSEALABLE != 0 {
        bail!("tdx sealing requires a TD without debug, profiling or migration: {attributes:#x}");
    }
    let field = |offset: usize| -> Result<[u8; SVN_SIZE]> {
        report[offset..offset + SVN_SIZE]
            .try_into()
            .context("invalid TDREPORT SVN")
    };
    Ok(SealingSvns {
        cpusvn: field(REPORT_CPUSVN)?,
        tee_tcb_svn: field(REPORT_TEE_TCB_SVN)?,
    })
}

/// The SVNs of the running TCB. Persist them before using the sealing seed;
/// later boots must reuse them.
pub fn current_svns() -> Result<SealingSvns> {
    let report = crate::get_report(&[0; 64]).context("failed to get TDREPORT")?;
    report_svns(&report.0)
}

/// Derive a 32-byte sealing seed bound to MRTD, MROWNER, RTMR0-3, the masked
/// ATTRIBUTES and XFAM, the given SVNs and the platform. Never logs the seed.
pub fn derive_sealing_seed(svns: &SealingSvns) -> Result<Zeroizing<[u8; 32]>> {
    // Rejects a debug, profiled or migratable TD before any key is derived.
    current_svns()?;
    let key = crate::get_key(&key_request(svns)).context("failed to derive TDX sealing key")?;
    let mut seed = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, &key[..KEY_SIZE_BYTES])
        .expand(SEED_INFO, seed.as_mut())
        .ok()
        .context("failed to expand TDX sealing key")?;
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_request_layout_is_pinned() {
        let svns = SealingSvns {
            cpusvn: [0x11; 16],
            tee_tcb_svn: [0x22; 16],
        };
        assert_eq!(
            hex::encode(key_request(&svns)),
            concat!(
                "0000000100000000",
                "030000000f000000",
                "710003f8000000c0",
                "ffff070000000000",
                "11111111111111111111111111111111",
                "22222222222222222222222222222222",
                "000000000000",
                "64737461636b2d7464782d7365616c2d6b65792d70726f76696465722d763100",
                "0000000000000000000000000000000000000000000000000000",
            )
        );
    }

    #[test]
    fn reads_svns_and_rejects_debug_tds() {
        let mut report = [0u8; 1024];
        report[REPORT_CPUSVN..REPORT_CPUSVN + 16].fill(1);
        report[REPORT_TEE_TCB_SVN..REPORT_TEE_TCB_SVN + 16].fill(2);
        let svns = report_svns(&report).unwrap();
        assert_eq!(svns.cpusvn, [1; 16]);
        assert_eq!(svns.tee_tcb_svn, [2; 16]);
        report[REPORT_ATTRIBUTES + 3] = 0x10; // SEPT_VE_DISABLE
        assert!(report_svns(&report).is_ok());
        for attribute in [1u64, 1 << 4, 1 << 29] {
            report[REPORT_ATTRIBUTES..REPORT_ATTRIBUTES + 8]
                .copy_from_slice(&attribute.to_le_bytes());
            assert!(report_svns(&report).is_err());
        }
    }
}
