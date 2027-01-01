// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! PCIe Device Serial Number of a GPU, read from its config space.
//!
//! The DSN is burned into the card and passes through VFIO unchanged, so the
//! guest and the host read the same value for the same card. That makes it
//! the key for joining guest GPU telemetry with host telemetry, where the PCI
//! addresses on the two sides have nothing in common.

use std::os::unix::fs::FileExt;

use anyhow::{Context, Result};

/// Extended capabilities start right after the 256-byte legacy config space.
const EXT_CAP_START: u64 = 0x100;
const EXT_CAP_END: u64 = 0x1000;
const EXT_CAP_ID_DSN: u32 = 0x0003;

/// Reads the DSN of the device NVML reports as `nvml_bus_id`.
///
/// Returns `None` when the device has no DSN capability, and also when the
/// extended config space is not reachable: a kernel booted with
/// `pci=nommconf`, or a caller without root, sees only the first 256 or 64
/// bytes.
pub(super) fn read(domain: u32, nvml_bus_id: &str) -> Result<Option<String>> {
    // NVML writes `00000000:1B:00.0`; sysfs names the device `0000:1b:00.0`.
    let (_, bus_device_function) = nvml_bus_id
        .split_once(':')
        .with_context(|| format!("unexpected NVML bus id {nvml_bus_id:?}"))?;
    let path = format!(
        "/sys/bus/pci/devices/{domain:04x}:{}/config",
        bus_device_function.to_ascii_lowercase()
    );
    let config = fs_err::File::open(&path)?;
    // Read only the dwords the walk visits. Every config access from a CVM is
    // a trap to the host, so reading the whole 4 KiB per sample is wasteful.
    Ok(find(|offset| {
        let mut dword = [0u8; 4];
        config
            .file()
            .read_exact_at(&mut dword, offset)
            .ok()
            .map(|()| u32::from_le_bytes(dword))
    }))
}

/// Walks the extended capability list for the DSN and formats it as `lspci`
/// does: eight bytes, most significant first, joined by `-`.
///
/// `read_dword` returns `None` past the end of what is readable. A header of
/// ID 0 is followed, not treated as the end: VFIO rewrites the first header
/// to ID 0 to hide the capability it describes, but keeps its next pointer.
fn find(read_dword: impl Fn(u64) -> Option<u32>) -> Option<String> {
    let mut offset = EXT_CAP_START;
    // Every capability takes at least one dword, so a longer chain is a loop.
    for _ in 0..(EXT_CAP_END - EXT_CAP_START) / 4 {
        let header = read_dword(offset)?;
        if header == 0 || header == u32::MAX {
            return None;
        }
        if header & 0xffff == EXT_CAP_ID_DSN {
            let low = read_dword(offset + 4)?;
            let high = read_dword(offset + 8)?;
            let serial = (u64::from(high) << 32 | u64::from(low)).to_be_bytes();
            let bytes: Vec<String> = serial.iter().map(|byte| format!("{byte:02x}")).collect();
            return Some(bytes.join("-"));
        }
        let next = u64::from(header >> 20) & 0xffc;
        if next < EXT_CAP_START {
            return None;
        }
        offset = next;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(id: u32, next: u32) -> u32 {
        (next << 20) | (1 << 16) | id
    }

    fn config_space(len: usize, dwords: &[(u64, u32)]) -> Vec<u8> {
        let mut config = vec![0u8; len];
        for &(offset, value) in dwords {
            let offset = offset as usize;
            config[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        config
    }

    fn find_in(config: &[u8]) -> Option<String> {
        find(|offset| {
            let offset = usize::try_from(offset).ok()?;
            let bytes = config.get(offset..offset + 4)?;
            Some(u32::from_le_bytes(bytes.try_into().ok()?))
        })
    }

    /// The layout a GPU behind VFIO shows the guest: the first header hidden
    /// as ID 0 but still pointing on, another capability, then the DSN.
    #[test]
    fn the_dsn_is_found_past_a_header_vfio_hid() {
        let config = config_space(
            0x1000,
            &[
                (0x100, header(0, 0x150)),
                (0x150, header(0x0001, 0x200)),
                (0x200, header(EXT_CAP_ID_DSN, 0)),
                (0x204, 0x89ab_cdef),
                (0x208, 0x0123_4567),
            ],
        );
        assert_eq!(find_in(&config).as_deref(), Some("01-23-45-67-89-ab-cd-ef"));
    }

    #[test]
    fn no_extended_config_space_means_no_dsn() {
        // `pci=nommconf` exposes 256 bytes; a non-root reader gets 64.
        assert_eq!(find_in(&config_space(0x100, &[])), None);
        assert_eq!(find_in(&config_space(0x40, &[])), None);
    }

    #[test]
    fn a_list_without_a_dsn_ends_with_none() {
        let empty = config_space(0x1000, &[]);
        assert_eq!(find_in(&empty), None);
        let no_dsn = config_space(0x1000, &[(0x100, header(0x0001, 0))]);
        assert_eq!(find_in(&no_dsn), None);
    }

    #[test]
    fn a_looping_list_ends() {
        let config = config_space(0x1000, &[(0x100, header(0x0001, 0x100))]);
        assert_eq!(find_in(&config), None);
    }

    #[test]
    fn a_truncated_dsn_is_not_reported() {
        let config = config_space(0x108, &[(0x100, header(EXT_CAP_ID_DSN, 0)), (0x104, 1)]);
        assert_eq!(find_in(&config), None);
    }
}
