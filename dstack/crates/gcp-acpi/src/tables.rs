// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

//! The fixed-layout ACPI tables. Table pointers hold offsets into the
//! `etc/vanadium/acpi/tables` blob and checksums are zero: the firmware fixes
//! both up while running the loader script, after measuring the blob.

use crate::{MachineConfig, NODES_PER_SOCKET};

/// Standard table header with GCE's OEM fields and a zero checksum.
pub(crate) fn table(signature: &[u8; 4], revision: u8, body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(36 + body.len()).expect("ACPI table fits in u32");
    let mut out = signature.to_vec();
    out.extend(length.to_le_bytes());
    out.extend([revision, 0]);
    out.extend(b"Google");
    out.extend(b"GOOG");
    out.extend(signature);
    out.extend(1u32.to_le_bytes());
    out.extend(b"GOOG");
    out.extend(1u32.to_le_bytes());
    out.extend(body);
    out
}

pub(crate) fn facs() -> Vec<u8> {
    let mut out = b"FACS".to_vec();
    out.extend(64u32.to_le_bytes());
    out.resize(64, 0);
    out
}

/// Generic Address Structure.
fn gas(space: u8, bit_width: u8, access_size: u8, address: u64) -> Vec<u8> {
    let mut out = vec![space, bit_width, 0, access_size];
    out.extend(address.to_le_bytes());
    out
}

const NULL_GAS: [u8; 12] = [0; 12];
const SYSTEM_IO: u8 = 1;
const PM1_EVT: u16 = 0xb000;
const PM1_CNT: u16 = 0xb004;
const PM_TMR: u16 = 0xb008;
const GPE0: u16 = 0xafe0;

/// FADT revision 6.4, PIIX4-style fixed hardware at 0xb000.
pub(crate) fn facp(facs: u32, dsdt: u32) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend(facs.to_le_bytes());
    b.extend(dsdt.to_le_bytes());
    b.extend([1, 0]); // reserved (model), unspecified PM profile
    b.extend(9u16.to_le_bytes()); // SCI_INT
    b.extend(0xb2u32.to_le_bytes()); // SMI_CMD
    b.extend([0xf1, 0xf0, 0, 0]); // ACPI_ENABLE, ACPI_DISABLE, S4BIOS_REQ, PSTATE_CNT
    for block in [PM1_EVT, 0, PM1_CNT, 0, 0, PM_TMR, GPE0, 0] {
        b.extend(u32::from(block).to_le_bytes());
    }
    b.extend([4, 2, 0, 4, 4, 0, 0, 0]); // block lengths, GPE1_BASE, CST_CNT
    b.extend(0xfffu16.to_le_bytes()); // P_LVL2_LAT: C2 unsupported
    b.extend(0xfffu16.to_le_bytes()); // P_LVL3_LAT: C3 unsupported
    b.extend([0; 4]); // FLUSH_SIZE, FLUSH_STRIDE
    b.extend([0; 5]); // DUTY_OFFSET, DUTY_WIDTH, DAY_ALRM, MON_ALRM, CENTURY
    b.extend([0; 3]); // IAPC_BOOT_ARCH, reserved
    b.extend(0x8485u32.to_le_bytes()); // WBINVD | PROC_C1 | SLP_BUTTON | RESET_REG_SUP | USE_PLATFORM_CLOCK
    b.extend(gas(SYSTEM_IO, 8, 1, 0xcf9)); // RESET_REG
    b.push(6); // RESET_VALUE
    b.extend([0, 0]); // ARM_BOOT_ARCH
    b.push(4); // FADT minor version
    b.extend(u64::from(facs).to_le_bytes());
    b.extend(u64::from(dsdt).to_le_bytes());
    b.extend(gas(SYSTEM_IO, 32, 2, PM1_EVT.into()));
    b.extend(NULL_GAS);
    b.extend(gas(SYSTEM_IO, 16, 2, PM1_CNT.into()));
    b.extend(NULL_GAS); // X_PM1b_CNT_BLK
    b.extend(NULL_GAS); // X_PM2_CNT_BLK
    b.extend(gas(SYSTEM_IO, 32, 3, PM_TMR.into()));
    b.extend(gas(SYSTEM_IO, 32, 1, GPE0.into()));
    b.extend(NULL_GAS); // X_GPE1_BLK
    b.extend(NULL_GAS); // SLEEP_CONTROL_REG
    b.extend(NULL_GAS); // SLEEP_STATUS_REG
    b.extend([0; 8]); // hypervisor vendor identity
    table(b"FACP", 6, &b)
}

/// APIC IDs in MADT order: the first thread of every core, then the siblings.
fn apic_ids(config: &MachineConfig) -> Vec<u8> {
    let mut ids: Vec<u8> = config.cpus().map(|(id, _)| id as u8).collect();
    ids.sort_by_key(|id| (id % 2, *id));
    ids
}

pub(crate) fn madt(config: &MachineConfig) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend(0xfee0_0000u32.to_le_bytes()); // local APIC address
    b.extend(1u32.to_le_bytes()); // PCAT_COMPAT
    for id in apic_ids(config) {
        b.extend([0, 8, id, id]); // processor local APIC: UID == APIC ID
        b.extend(1u32.to_le_bytes()); // enabled
    }
    b.extend([1, 12, 0, 0]); // I/O APIC 0
    b.extend(0xfec0_0000u32.to_le_bytes());
    b.extend(0u32.to_le_bytes()); // GSI base
    for irq in [5u8, 9, 10, 11] {
        b.extend([2, 10, 0, irq]); // interrupt source override, ISA bus
        b.extend(u32::from(irq).to_le_bytes());
        b.extend(0xdu16.to_le_bytes()); // active high, level triggered
    }
    b.extend([4, 6, 0xff, 0, 0, 1]); // local APIC NMI on LINT1 of every processor
    table(b"APIC", 5, &b)
}

pub(crate) fn waet() -> Vec<u8> {
    table(b"WAET", 1, &2u32.to_le_bytes()) // ACPI PM timer: one read is good enough
}

pub(crate) fn srat(config: &MachineConfig) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend(1u32.to_le_bytes()); // reserved, must be 1
    b.extend([0; 8]);
    for (id, node) in config.cpus() {
        b.extend([0, 16, node as u8, id as u8]); // processor affinity
        b.extend(1u32.to_le_bytes()); // enabled
        b.extend([0; 4]); // SAPIC EID, proximity domain [31:8]
        b.extend([0; 4]); // clock domain
    }
    let mut memory = |node: u32, base: u64, length: u64| {
        b.extend([1, 40]);
        b.extend(node.to_le_bytes());
        b.extend([0; 2]);
        b.extend(base.to_le_bytes());
        b.extend(length.to_le_bytes());
        b.extend([0; 4]);
        b.extend(1u32.to_le_bytes()); // enabled
        b.extend([0; 8]);
    };
    memory(0, 0, 0xa_0000);
    memory(0, 0x10_0000, config.low_memory_end() - 0x10_0000);
    for (node, base, length) in config.high_memory() {
        memory(node, base, length);
    }
    table(b"SRAT", 3, &b)
}

/// Relative distances: 10 within a node, 12 between the two nodes of a
/// socket, 21 across sockets.
pub(crate) fn slit(config: &MachineConfig) -> Vec<u8> {
    let nodes = config.numa_nodes;
    let mut b = u64::from(nodes).to_le_bytes().to_vec();
    for i in 0..nodes {
        for j in 0..nodes {
            b.push(
                match (i == j, i / NODES_PER_SOCKET == j / NODES_PER_SOCKET) {
                    (true, _) => 10,
                    (false, true) => 12,
                    (false, false) => 21,
                },
            );
        }
    }
    table(b"SLIT", 1, &b)
}

pub(crate) fn rsdt(entries: &[u32]) -> Vec<u8> {
    let body: Vec<u8> = entries.iter().flat_map(|e| e.to_le_bytes()).collect();
    table(b"RSDT", 1, &body)
}

/// ACPI 1.0 RSDP padded to the 2.0 size, as GCE ships it.
pub(crate) fn rsdp(rsdt: u32) -> Vec<u8> {
    let mut out = b"RSD PTR ".to_vec();
    out.push(0); // checksum
    out.extend(b"Google");
    out.push(0); // revision
    out.extend(rsdt.to_le_bytes());
    out.resize(36, 0);
    out
}
