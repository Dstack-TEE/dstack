// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

//! Pure Rust generation of the ACPI blobs Google Compute Engine hands its
//! TDX guests over fw_cfg.
//!
//! GCE's TDVF measures `etc/table-loader`, `etc/vanadium/acpi/rsdp` and
//! `etc/vanadium/acpi/tables` into RTMR0 as three `ACPI DATA` events. They
//! are a function of the vCPU count and memory size only: disks, local SSDs
//! and the zone do not change them. The output matches GCE byte for byte for
//! the c3-standard-4, -8 and -22 shapes captured in the tests; larger,
//! multi-socket shapes have not been captured and may differ, in which case
//! the generated digests simply will not match the event log.

mod aml;
mod dsdt;
mod loader;
mod ssdt;
mod tables;

use loader::{Loader, ZONE_FSEG, ZONE_HIGH};

pub const LOADER_FILE: &str = "etc/table-loader";
pub const RSDP_FILE: &str = "etc/vanadium/acpi/rsdp";
pub const TABLES_FILE: &str = "etc/vanadium/acpi/tables";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachineConfig {
    pub cpu_count: u16,
    pub memory_size: u64,
}

impl MachineConfig {
    /// A c3-standard shape: 4 GiB of memory per vCPU.
    pub fn c3_standard(cpu_count: u16) -> Self {
        Self {
            cpu_count,
            memory_size: u64::from(cpu_count) << 32,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpiBlobs {
    pub tables: Vec<u8>,
    pub rsdp: Vec<u8>,
    pub loader: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("unsupported vCPU count {0}: APIC IDs are 8-bit")]
    CpuCount(u16),
    #[error("memory size {0:#x} does not cover low memory")]
    MemorySize(u64),
}

/// Generate the three measured fw_cfg blobs for one machine shape.
pub fn build(config: &MachineConfig) -> Result<AcpiBlobs, Error> {
    if !(1..=255).contains(&config.cpu_count) {
        return Err(Error::CpuCount(config.cpu_count));
    }
    if config.memory_size <= 0x10_0000 {
        return Err(Error::MemorySize(config.memory_size));
    }

    let mut blob = Blob::default();
    let facs = blob.place(tables::facs());
    let dsdt = blob.place(tables::table(b"DSDT", 2, &dsdt::body()));
    let facp = blob.place(tables::facp(facs.offset, dsdt.offset));
    let ssdt = blob.place(tables::table(b"SSDT", 2, &ssdt::body(config.cpu_count)));
    let madt = blob.place(tables::madt(config));
    let waet = blob.place(tables::waet());
    let srat = blob.place(tables::srat(config));
    blob.0.resize(blob.0.len() + 64, 0); // GCE leaves 64 unused bytes here
    let rsdt_entries = [facp, srat, madt, ssdt, waet];
    let rsdt = blob.place(tables::rsdt(&rsdt_entries.map(|t| t.offset)));
    let rsdp = tables::rsdp(rsdt.offset);

    let window_offsets: Vec<u32> = dsdt::PCI_WINDOW_NAMES
        .iter()
        .map(|n| dsdt.offset + blob.name_value_offset(dsdt, n))
        .collect();
    let mut l = Loader::default();
    l.allocate(RSDP_FILE, 16, ZONE_FSEG);
    l.allocate(TABLES_FILE, 64, ZONE_HIGH);
    l.patch_pci_windows(&window_offsets);
    blob.checksum(&mut l, dsdt);
    for (field, size) in [(0x84, 8), (0x24, 4), (0x8c, 8), (0x28, 4)] {
        // X_FIRMWARE_CTRL, FIRMWARE_CTRL, X_DSDT, DSDT
        l.add_pointer(TABLES_FILE, TABLES_FILE, facp.offset + field, size);
    }
    for t in [facp, ssdt, madt, waet, srat] {
        blob.checksum(&mut l, t);
    }
    for i in 0..rsdt_entries.len() as u32 {
        l.add_pointer(TABLES_FILE, TABLES_FILE, rsdt.offset + 36 + 4 * i, 4);
    }
    blob.checksum(&mut l, rsdt);
    l.add_pointer(RSDP_FILE, TABLES_FILE, 16, 4);
    l.add_checksum(RSDP_FILE, 8, 0, rsdp.len() as u32);

    Ok(AcpiBlobs {
        tables: blob.0,
        rsdp,
        loader: l.finish(),
    })
}

#[derive(Clone, Copy)]
struct Placed {
    offset: u32,
    length: u32,
}

/// `etc/vanadium/acpi/tables`: tables packed on 16-byte boundaries.
#[derive(Default)]
struct Blob(Vec<u8>);

impl Blob {
    fn place(&mut self, table: Vec<u8>) -> Placed {
        self.0.resize(self.0.len().next_multiple_of(16), 0);
        let placed = Placed {
            offset: self.0.len() as u32,
            length: table.len() as u32,
        };
        self.0.extend(table);
        placed
    }

    fn checksum(&self, loader: &mut Loader, t: Placed) {
        loader.add_checksum(TABLES_FILE, t.offset + 9, t.offset, t.length);
    }

    /// Offset, within `t`, of the integer data of `Name (n, ...)`.
    fn name_value_offset(&self, t: Placed, n: &str) -> u32 {
        let table = &self.0[t.offset as usize..(t.offset + t.length) as usize];
        let mut needle = vec![0x08];
        needle.extend(aml::name_seg(n));
        let at = table
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap_or_else(|| panic!("DSDT has no {n}"));
        (at + needle.len() + 1) as u32 // skip the integer prefix byte
    }
}

#[cfg(test)]
mod tests;
