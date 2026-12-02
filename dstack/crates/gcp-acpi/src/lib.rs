// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

//! Pure Rust generation of the ACPI blobs Google Compute Engine hands its
//! TDX guests over fw_cfg.
//!
//! GCE's TDVF measures `etc/table-loader`, `etc/vanadium/acpi/rsdp` and
//! `etc/vanadium/acpi/tables` into RTMR0 as three `ACPI DATA` events. They
//! are a function of the vCPU count, memory size and whether a GPU is
//! attached: disks, local SSDs and the zone do not change them. The output
//! matches GCE byte for byte for c3-standard-4, -8, -22, -44, -88 and -176
//! and a3-highgpu-1g (one H100), which the tests replay.

mod aml;
mod dsdt;
mod loader;
mod ssdt;
mod tables;

use loader::{Loader, ZONE_FSEG, ZONE_HIGH};

pub const LOADER_FILE: &str = "etc/table-loader";
pub const RSDP_FILE: &str = "etc/vanadium/acpi/rsdp";
pub const TABLES_FILE: &str = "etc/vanadium/acpi/tables";

const GIB: u64 = 1 << 30;

/// The vCPUs GCE places on one NUMA node; two nodes make a socket.
const CPUS_PER_NODE: u16 = 44;
const NODES_PER_SOCKET: u16 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachineConfig {
    pub cpu_count: u16,
    pub memory_size: u64,
    /// NUMA nodes. vCPUs and memory are split evenly between them.
    pub numa_nodes: u16,
    /// A GPU behind a second PCI root bridge, as on a3-highgpu-1g.
    pub gpu: bool,
}

impl MachineConfig {
    /// The topology GCE gives a TDX VM of this size.
    pub fn gce(cpu_count: u16, memory_size: u64, gpu: bool) -> Self {
        Self {
            cpu_count,
            memory_size,
            numa_nodes: cpu_count.div_ceil(CPUS_PER_NODE).max(1),
            gpu,
        }
    }

    /// A c3-standard shape: 4 GiB of memory per vCPU.
    pub fn c3_standard(cpu_count: u16) -> Self {
        Self::gce(cpu_count, u64::from(cpu_count) << 32, false)
    }

    /// End of the RAM below the 32-bit PCI hole, which a GPU widens.
    pub fn low_memory_end(&self) -> u64 {
        let end = if self.gpu { 2 * GIB } else { 3 * GIB };
        end.min(self.node_memory())
    }

    /// `(NUMA node, base, length)` of the RAM above 4 GiB: node 0 continues
    /// the low RAM there and every further node follows contiguously.
    pub fn high_memory(&self) -> impl Iterator<Item = (u32, u64, u64)> {
        let node_memory = self.node_memory();
        let node0 = node_memory - self.low_memory_end();
        (0..u32::from(self.numa_nodes))
            .map(move |node| match node {
                0 => (0, 4 * GIB, node0),
                _ => (
                    node,
                    4 * GIB + node0 + u64::from(node - 1) * node_memory,
                    node_memory,
                ),
            })
            .filter(|&(_, _, length)| length > 0)
    }

    fn node_memory(&self) -> u64 {
        self.memory_size / u64::from(self.numa_nodes)
    }

    /// `(APIC ID, NUMA node)` of every vCPU. Each socket starts at the next
    /// power of two of its thread count.
    fn cpus(&self) -> impl Iterator<Item = (u16, u32)> + Clone {
        let per_node = self.cpu_count / self.numa_nodes;
        let per_socket = per_node * NODES_PER_SOCKET.min(self.numa_nodes);
        let stride = per_socket.next_power_of_two();
        (0..self.cpu_count).map(move |i| {
            (
                i / per_socket * stride + i % per_socket,
                u32::from(i / per_node),
            )
        })
    }

    fn max_apic_id(&self) -> u16 {
        self.cpus().last().map_or(0, |(id, _)| id)
    }

    fn validate(&self) -> Result<(), Error> {
        let (cpus, nodes) = (self.cpu_count, self.numa_nodes);
        if nodes == 0 || cpus == 0 || !cpus.is_multiple_of(nodes) || self.max_apic_id() > 255 {
            return Err(Error::Topology(cpus, nodes));
        }
        if !self.memory_size.is_multiple_of(u64::from(nodes)) || self.node_memory() <= 0x10_0000 {
            return Err(Error::MemorySize(self.memory_size));
        }
        Ok(())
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
    #[error("unsupported topology: {0} vCPUs on {1} NUMA nodes")]
    Topology(u16, u16),
    #[error("memory size {0:#x} does not cover low memory")]
    MemorySize(u64),
}

/// Generate the three measured fw_cfg blobs for one machine shape.
pub fn build(config: &MachineConfig) -> Result<AcpiBlobs, Error> {
    config.validate()?;

    let mut blob = Blob::default();
    let facs = blob.place(tables::facs());
    let dsdt = blob.place(tables::table(b"DSDT", 2, &dsdt::body(config.gpu)));
    let facp = blob.place(tables::facp(facs.offset, dsdt.offset));
    let ssdt = blob.place(tables::table(b"SSDT", 2, &ssdt::body(config)));
    let madt = blob.place(tables::madt(config));
    let waet = blob.place(tables::waet());
    let srat = blob.place(tables::srat(config));
    // GCE pads around the SLIT slot, which stays empty on single-node shapes.
    blob.pad(16);
    let slit = (config.numa_nodes > 1).then(|| blob.place(tables::slit(config)));
    blob.pad(if slit.is_some() { 32 } else { 48 });
    let rsdt_entries: Vec<Placed> = [facp, srat, madt, ssdt, waet]
        .into_iter()
        .chain(slit)
        .collect();
    let rsdt = blob.place(tables::rsdt(
        &rsdt_entries.iter().map(|t| t.offset).collect::<Vec<_>>(),
    ));
    let rsdp = tables::rsdp(rsdt.offset);

    let mut l = Loader::default();
    l.allocate(RSDP_FILE, 16, ZONE_FSEG);
    l.allocate(TABLES_FILE, 64, ZONE_HIGH);
    for (index, bridge) in dsdt::host_bridges(config.gpu).enumerate() {
        let offsets: Vec<u32> = dsdt::PCI_WINDOW_NAMES
            .iter()
            .map(|n| blob.name_value_offset(dsdt, bridge, n))
            .collect();
        l.patch_pci_windows(&offsets, index as u32);
    }
    blob.checksum(&mut l, dsdt);
    for (field, size) in [(0x84, 8), (0x24, 4), (0x8c, 8), (0x28, 4)] {
        // X_FIRMWARE_CTRL, FIRMWARE_CTRL, X_DSDT, DSDT
        l.add_pointer(TABLES_FILE, TABLES_FILE, facp.offset + field, size);
    }
    for t in [facp, ssdt, madt, waet, srat].into_iter().chain(slit) {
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

    fn pad(&mut self, len: usize) {
        self.0.resize(self.0.len().next_multiple_of(16) + len, 0);
    }

    /// Blob offset of the integer data of `Name (n, ...)` inside `Device (device)`
    /// of table `t`.
    fn name_value_offset(&self, t: Placed, device: &str, n: &str) -> u32 {
        let table = &self.0[t.offset as usize..(t.offset + t.length) as usize];
        let find = |from: usize, needle: &[u8]| {
            table[from..]
                .windows(needle.len())
                .position(|w| w == needle)
                .map(|at| from + at + needle.len())
                .unwrap_or_else(|| panic!("DSDT has no {device}.{n}"))
        };
        let device_start = find(0, &aml::name_seg(device));
        let mut name_op = vec![0x08];
        name_op.extend(aml::name_seg(n));
        // Skip the integer prefix byte.
        t.offset + find(device_start, &name_op) as u32 + 1
    }
}

#[cfg(test)]
mod tests;
