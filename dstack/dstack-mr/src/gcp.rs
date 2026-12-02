// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

//! GCP TDX boot-chain verification.
//!
//! GCE boots dstack's UKI disk with its own TDVF. This module checks every
//! register that boot produces instead of only the vTPM:
//!
//! - MRTD must be one of the GCE firmware builds listed in [`FIRMWARE`].
//! - RTMR[0] is replayed from the attested event log. The firmware volume,
//!   TD HOB and ACPI events must equal values recomputed here; the remaining
//!   events are UEFI variables, whose contents only drive Secure Boot and
//!   boot-device selection, both of which RTMR[1] pins down.
//! - RTMR[1] and RTMR[2] must equal the image's `measurement.gcp.cbor`, which
//!   [`image_measurement`] derives from the UKI and its disk at build time.

use anyhow::{bail, ensure, Context, Result};
use cc_eventlog::TdxEvent;
use dstack_types::GcpTdxImageMeasurement;
pub use gcp_acpi::MachineConfig;
use hex_literal::hex;
use object::read::pe::PeFile64;

use crate::kernel::authenticode_sha384_hash;
use crate::tdx::rtmr0_acpi_hashes_from_event_log;
use crate::util::{measure_log, measure_sha384};
use crate::TdxMeasurements;

/// A GCE TDVF build, identified by its MRTD.
struct Firmware {
    /// Upload date of the build in `gs://gce_tcb_integrity/ovmf_x64_csm/`.
    released: &'static str,
    mrtd: [u8; 48],
    /// SHA-384 of the configuration firmware volume, measured into RTMR[0].
    cfv: [u8; 48],
}

/// GCE TDVF builds this verifier accepts: the builds GCE deployed as of
/// 2026-12 (2026-06-26 on a3-highgpu hosts, 2026-08-31 on c3) and the TDX
/// builds Google has endorsed since. MRTD and CFV are computed from the
/// published `.fd` images, whose TDX endorsements Google signs.
const FIRMWARE: &[Firmware] = &[
    Firmware {
        released: "2026-06-26",
        mrtd: hex!("8feb9ece523f9e458b156ffd84268bd88e6bfae2054c107d35a70f235e2fab67273bb4cb4d9e986e38a71ae4a402c4b6"),
        cfv: hex!("1b0f9128a714869da1b6e8082d41f37f37f0f1f98b56eeb9074df94707a5994f0e9e8fe80725580274724ae6c179a1fb"),
    },
    Firmware {
        released: "2026-08-31",
        mrtd: hex!("f21e6b48743fe14c2d090078ca1197f09ae4c99438677f2c79901ef80e2aeefe2f9a7eb6e3eb3b5047c4f1511731e5d3"),
        cfv: hex!("98f78a03fdbd6f31e54b65dd0518b9a043b05c700339efb71ffae8335d6d1e60395dc5b0c719d5c1ccb41af64fd88849"),
    },
    Firmware {
        released: "2026-09-01",
        mrtd: hex!("5546bb7690b1a521034b85d57fa910b272aeebe09c373bc1573e02d9c3a02984c1bebbab575214c5bdee794b9a2325b9"),
        cfv: hex!("b44896db0078a89cda6b0b9ccb765f8088d1fcb151ab36e8866881ddec184307548810b6b203a93ad9166f5998416aa4"),
    },
    Firmware {
        released: "2026-10-05",
        mrtd: hex!("85aefc5d443857c9df7fdcb2a52819268aaa5f094a40601fad6d525d18651c005fe23f4efb9c10d02e3fa27edf147b7b"),
        cfv: hex!("b054c5f393e176aed46a4ada530fedf6fd4c7159c98b805153e408e294a33325d625d9a685829d1612e95b4c33a5a9c9"),
    },
    Firmware {
        released: "2026-11-04",
        mrtd: hex!("8fd75eca6224a7adfb22d3c65d41cd0e8ba0e5d9a67d97f084fafa9aa2c1eff61829137cfd58e7e3cdaa7602c58912c5"),
        cfv: hex!("ff46b9e8ffb8ef8657e2004db29aba1364edcb33beddf4ac43fd6eb938019473aa887f83b28bae688fa796031bafdeb7"),
    },
    Firmware {
        released: "2026-11-04",
        mrtd: hex!("7f1769ec253b5b99541974edc4f3cf1af0c35aba43ebeb4e4962d78a73ec46e3833960c98b6d5906e89ed63fb687ba20"),
        cfv: hex!("d972b290aa49524ead50a9787b48f0014ae27b56d84bb2140d0cf7accf040b5f8c63efdf3f088a71b673e0300fdd53da"),
    },
];

/// TDVF metadata sections of every build in [`FIRMWARE`], in metadata order
/// (BFV, CFV, three temporary-memory ranges around the TD HOB), as
/// `(guest address, size)`.
const TDVF_SECTIONS: [(u64, u64); 6] = [
    (0xffe2_0000, 0x1e_0000),
    (0xffe0_0000, 0x2_0000),
    (0x81_1000, 0xf000),
    (0x80_b000, 0x2000),
    (0x80_9000, 0x2000),
    (0x80_0000, 0x6000),
];
const TD_HOB_BASE: u64 = 0x80_9000;

/// The machine shapes GCE offers for TDX VMs, tried when the VM config does
/// not name one.
fn gce_tdx_shapes() -> impl Iterator<Item = MachineConfig> {
    [4, 8, 22, 44, 88, 176]
        .map(MachineConfig::c3_standard)
        .into_iter()
        .chain([MachineConfig::gce(26, 234 << 30, true)]) // a3-highgpu-1g
}

const EV_SEPARATOR: u32 = 0x4;
const EV_ACPI_DATA: u32 = 0xa;
const EV_EFI_VARIABLE_DRIVER_CONFIG: u32 = 0x8000_0001;
const EV_EFI_VARIABLE_BOOT: u32 = 0x8000_0002;
const EV_EFI_PLATFORM_FIRMWARE_BLOB2: u32 = 0x8000_000a;
const EV_EFI_HANDOFF_TABLES2: u32 = 0x8000_000b;
const EV_EFI_VARIABLE_AUTHORITY: u32 = 0x8000_00e0;

/// The TD HOB GCE hands to TDVF: one resource per TDVF section, then the rest
/// of RAM as unaccepted memory: below the PCI hole, then one range per NUMA
/// node from 4 GiB upwards.
fn td_hob(machine: &MachineConfig) -> Vec<u8> {
    const SYSTEM_MEMORY: u32 = 0;
    const UNACCEPTED_MEMORY: u32 = 7;
    const PRESENT_INITIALIZED_TESTED: u32 = 0x7;
    const UNACCEPTED_ATTRIBUTES: u32 = 0x1000_0007;

    // EFI_HOB_HANDOFF_INFO_TABLE, version 9; EfiEndOfHobList is patched below.
    let mut hob = vec![0u8; 56];
    hob[..4].copy_from_slice(&[0x01, 0x00, 56, 0]);
    hob[8..12].copy_from_slice(&9u32.to_le_bytes());
    let mut resource = |kind: u32, attributes: u32, start: u64, length: u64| {
        hob.extend([0x03, 0x00, 48, 0, 0, 0, 0, 0]);
        hob.extend([0; 16]); // owner GUID
        hob.extend(kind.to_le_bytes());
        hob.extend(attributes.to_le_bytes());
        hob.extend(start.to_le_bytes());
        hob.extend(length.to_le_bytes());
    };
    for (start, length) in TDVF_SECTIONS {
        resource(SYSTEM_MEMORY, PRESENT_INITIALIZED_TESTED, start, length);
    }
    let low_end = machine.low_memory_end();
    let mut accepted: Vec<_> = TDVF_SECTIONS
        .into_iter()
        .filter(|(start, length)| start + length <= low_end)
        .collect();
    accepted.sort();
    let mut cursor = 0;
    for (start, length) in accepted {
        if start > cursor {
            resource(
                UNACCEPTED_MEMORY,
                UNACCEPTED_ATTRIBUTES,
                cursor,
                start - cursor,
            );
        }
        cursor = start + length;
    }
    resource(
        UNACCEPTED_MEMORY,
        UNACCEPTED_ATTRIBUTES,
        cursor,
        low_end - cursor,
    );
    for (_, base, length) in machine.high_memory() {
        resource(UNACCEPTED_MEMORY, UNACCEPTED_ATTRIBUTES, base, length);
    }
    let end_of_hob_list = TD_HOB_BASE + hob.len() as u64;
    hob[48..56].copy_from_slice(&end_of_hob_list.to_le_bytes());
    hob
}

/// Verify MRTD and RTMR[0..2] of a GCP TDX boot against its image measurement.
///
/// `verified_mrs` must come from a verified quote and `event_log` must hold the
/// RTMR[0] events of that boot (payloads may be stripped; ACPI DATA events must
/// carry their names). `machine` names the VM shape; when absent, every shape
/// GCE offers for TDX is tried. Either way the shape is only a hint: it must
/// reproduce the measured ACPI tables. Does not judge RTMR[3] or the vTPM.
pub fn verify_gcp_tdx_boot(
    verified_mrs: &TdxMeasurements,
    event_log: &[TdxEvent],
    image: &GcpTdxImageMeasurement,
    machine: Option<MachineConfig>,
) -> Result<()> {
    let firmware = FIRMWARE
        .iter()
        .find(|f| f.mrtd[..] == verified_mrs.mrtd[..])
        .with_context(|| {
            format!(
                "MRTD {} is not a known GCE TDVF build",
                hex::encode(&verified_mrs.mrtd)
            )
        })?;
    let candidates: Vec<MachineConfig> = match machine {
        Some(machine) => vec![machine],
        None => gce_tdx_shapes().collect(),
    };
    verify_rtmr0(firmware, verified_mrs, event_log, &candidates)
        .with_context(|| format!("RTMR0 of GCE TDVF {} does not verify", firmware.released))?;
    for (name, expected, actual) in [
        ("RTMR1", &image.rtmr1, &verified_mrs.rtmr1),
        ("RTMR2", &image.rtmr2, &verified_mrs.rtmr2),
    ] {
        ensure!(
            expected == actual,
            "{name} mismatch: expected={}, actual={}",
            hex::encode(expected),
            hex::encode(actual)
        );
    }
    Ok(())
}

fn verify_rtmr0(
    firmware: &Firmware,
    verified_mrs: &TdxMeasurements,
    event_log: &[TdxEvent],
    candidates: &[MachineConfig],
) -> Result<()> {
    let events: Vec<&TdxEvent> = event_log.iter().filter(|e| e.imr == 0).collect();
    let replayed = measure_log(&events.iter().map(|e| e.digest()).collect::<Vec<_>>());
    ensure!(
        replayed == verified_mrs.rtmr0,
        "event log replays to {}, quote has {}",
        hex::encode(&replayed),
        hex::encode(&verified_mrs.rtmr0)
    );

    // The ACPI tables pin down the machine shape; the TD HOB then has to match
    // the memory layout of that same shape.
    let reported_acpi = rtmr0_acpi_hashes_from_event_log(event_log)?;
    let reported = [
        reported_acpi.loader,
        reported_acpi.rsdp,
        reported_acpi.tables,
    ];
    let machine = candidates
        .iter()
        .find(|machine| {
            gcp_acpi::build(machine).is_ok_and(|blobs| {
                [blobs.loader, blobs.rsdp, blobs.tables].map(|b| measure_sha384(&b)) == reported
            })
        })
        .with_context(|| format!("ACPI tables match none of the machine shapes {candidates:?}"))?;

    let separator = measure_sha384(&[0; 4]);
    let hob = measure_sha384(&td_hob(machine));
    let mut seen_hob = 0;
    let mut seen_cfv = 0;
    let mut seen_separator = 0;
    for event in events {
        let digest = event.digest();
        match event.event_type {
            EV_EFI_HANDOFF_TABLES2 => {
                ensure!(digest == hob, "TD HOB does not match {machine:?}");
                seen_hob += 1;
            }
            EV_EFI_PLATFORM_FIRMWARE_BLOB2 => {
                ensure!(
                    digest[..] == firmware.cfv,
                    "configuration firmware volume mismatch"
                );
                seen_cfv += 1;
            }
            EV_SEPARATOR => {
                ensure!(digest == separator, "unexpected separator digest");
                seen_separator += 1;
            }
            // Checked against the regenerated tables above.
            EV_ACPI_DATA => {}
            EV_EFI_VARIABLE_DRIVER_CONFIG | EV_EFI_VARIABLE_BOOT | EV_EFI_VARIABLE_AUTHORITY => {}
            other => bail!("unexpected RTMR0 event type {other:#x}"),
        }
    }
    ensure!(
        (seen_hob, seen_cfv, seen_separator) == (1, 1, 1),
        "expected one TD HOB, CFV and separator event, found {seen_hob}, {seen_cfv} and {seen_separator}"
    );
    Ok(())
}

/// UKI sections systemd-stub measures, in the order it measures them.
const UKI_MEASURED_SECTIONS: [&str; 10] = [
    ".linux", ".osrel", ".cmdline", ".initrd", ".ucode", ".splash", ".dtb", ".uname", ".sbat",
    ".pcrpkey",
];
/// Sections of a UKI that are not measured: the stub's own PE sections and the
/// signature over the measurements.
const UKI_UNMEASURED_SECTIONS: [&str; 7] = [
    ".text", ".rodata", ".data", ".sdmagic", ".reloc", ".pcrsig", ".bss",
];

/// Compute the RTMR[1] and RTMR[2] values GCE's TDVF produces when booting
/// `uki` from the disk whose first sectors are `disk_head`.
pub fn image_measurement(uki: &[u8], disk_head: &[u8]) -> Result<GcpTdxImageMeasurement> {
    let pe = PeFile64::parse(uki).context("UKI is not a PE32+ image")?;
    let mut sections = Vec::new();
    for section in pe.section_table().iter() {
        let name = std::str::from_utf8(section.raw_name())
            .context("UKI section name is not UTF-8")?
            .trim_end_matches('\0');
        let start = section.pointer_to_raw_data.get(object::LittleEndian) as usize;
        let size = section.virtual_size.get(object::LittleEndian) as usize;
        let data = uki
            .get(start..start + size)
            .with_context(|| format!("UKI section {name} exceeds the file"))?;
        sections.push((name, data));
    }
    if let Some((name, _)) = sections.iter().find(|(name, _)| {
        !UKI_MEASURED_SECTIONS.contains(name) && !UKI_UNMEASURED_SECTIONS.contains(name)
    }) {
        bail!("UKI section {name} is not modeled");
    }
    let section = |name: &str| sections.iter().find(|(n, _)| *n == name).map(|(_, d)| *d);
    let kernel = section(".linux").context("UKI has no .linux section")?;

    // Boot manager, GPT, the UKI and the kernel it loads, then ExitBootServices.
    let rtmr1 = measure_log(&[
        measure_sha384(b"Calling EFI Application from Boot Option"),
        measure_sha384(&[0; 4]),
        measure_sha384(&gpt_event_data(disk_head)?),
        authenticode_sha384_hash(uki)?,
        authenticode_sha384_hash(kernel)?,
        measure_sha384(b"Exit Boot Services Invocation"),
        measure_sha384(b"Exit Boot Services Returned with Success"),
    ]);
    // systemd-stub: the NUL-terminated name of every section, then its contents.
    let rtmr2 = measure_log(
        &UKI_MEASURED_SECTIONS
            .iter()
            .filter_map(|name| Some((name, section(name)?)))
            .flat_map(|(name, data)| {
                [
                    measure_sha384(&[name.as_bytes(), &[0]].concat()),
                    measure_sha384(data),
                ]
            })
            .collect::<Vec<_>>(),
    );
    Ok(GcpTdxImageMeasurement { rtmr1, rtmr2 })
}

/// `UEFI_GPT_DATA` as TDVF measures it: the primary GPT header followed by the
/// count and contents of the used partition entries.
fn gpt_event_data(disk: &[u8]) -> Result<Vec<u8>> {
    const SECTOR: usize = 512;
    let header = disk
        .get(SECTOR..2 * SECTOR)
        .context("disk has no GPT header")?;
    ensure!(&header[..8] == b"EFI PART", "disk has no GPT header");
    let le32 = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().unwrap()) as usize;
    let header_size = le32(12);
    let entries_lba = u64::from_le_bytes(header[72..80].try_into().unwrap()) as usize;
    let (count, entry_size) = (le32(80), le32(84));
    ensure!(
        header_size <= SECTOR && entry_size >= 16,
        "malformed GPT header"
    );
    let entries_start = entries_lba * SECTOR;
    let entries = disk
        .get(entries_start..entries_start + count * entry_size)
        .context("GPT partition entries lie beyond the supplied disk head")?;
    let used: Vec<&[u8]> = entries
        .chunks(entry_size)
        .filter(|entry| entry[..16] != [0; 16])
        .collect();
    let mut data = header[..header_size].to_vec();
    data.extend((used.len() as u64).to_le_bytes());
    data.extend(used.concat());
    Ok(data)
}

#[cfg(test)]
mod tests;
