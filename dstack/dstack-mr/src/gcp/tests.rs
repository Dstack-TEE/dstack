// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// A GCP TDX boot captured on GCE: its MRs and RTMR[0] event log.
struct Boot {
    mrs: TdxMeasurements,
    events: Vec<TdxEvent>,
}

fn load(fixture: &str) -> Boot {
    let mut mrs = TdxMeasurements {
        mrtd: vec![],
        rtmr0: vec![],
        rtmr1: vec![],
        rtmr2: vec![],
    };
    let mut events = Vec::new();
    for line in fixture.lines().filter(|l| !l.starts_with('#')) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let bytes = |i: usize| hex::decode(fields[i]).unwrap();
        match fields[0] {
            "mrtd" => mrs.mrtd = bytes(1),
            "rtmr0" => mrs.rtmr0 = bytes(1),
            "rtmr1" => mrs.rtmr1 = bytes(1),
            "rtmr2" => mrs.rtmr2 = bytes(1),
            "event" => {
                let event_type =
                    u32::from_str_radix(fields[1].trim_start_matches("0x"), 16).unwrap();
                let name = fields.get(3).copied().unwrap_or_default().to_string();
                let payload = if event_type == EV_ACPI_DATA {
                    b"ACPI DATA".to_vec()
                } else {
                    vec![]
                };
                let mut event = TdxEvent::new(0, event_type, name, payload);
                event.digest = bytes(2);
                events.push(event);
            }
            other => panic!("unknown fixture line {other}"),
        }
    }
    Boot { mrs, events }
}

/// The shape of the dstack boot fixture.
const C3_4: MachineConfig = MachineConfig {
    cpu_count: 4,
    memory_size: 16 << 30,
    numa_nodes: 1,
    gpu: false,
};

/// A c3-standard shape: 4 GiB per vCPU, at most 44 vCPUs per NUMA node.
fn c3_standard(cpu_count: u16, numa_nodes: u16) -> MachineConfig {
    MachineConfig {
        cpu_count,
        memory_size: u64::from(cpu_count) << 32,
        numa_nodes,
        gpu: false,
    }
}

const A3_HIGHGPU_1G: MachineConfig = MachineConfig {
    cpu_count: 26,
    memory_size: 234 << 30,
    numa_nodes: 1,
    gpu: true,
};

fn dstack_boot() -> Boot {
    load(include_str!(
        "../../tests/fixtures/gcp-tdx/dstack-0.6.7-c3-standard-4.txt"
    ))
}

fn image(boot: &Boot) -> GcpTdxImageMeasurement {
    GcpTdxImageMeasurement {
        rtmr1: boot.mrs.rtmr1.clone(),
        rtmr2: boot.mrs.rtmr2.clone(),
    }
}

/// Replace one RTMR[0] event digest and recompute RTMR[0], as a host that
/// controls the event log and the measured inputs could.
fn tamper(boot: &mut Boot, event_type: u32, digest: Vec<u8>) {
    let event = boot
        .events
        .iter_mut()
        .find(|e| e.event_type == event_type)
        .unwrap();
    event.digest = digest;
    boot.mrs.rtmr0 = measure_log(&boot.events.iter().map(|e| e.digest()).collect::<Vec<_>>());
}

#[test]
fn captured_boots_verify() {
    for (fixture, machine) in [
        (
            include_str!("../../tests/fixtures/gcp-tdx/dstack-0.6.7-c3-standard-4.txt"),
            C3_4,
        ),
        (
            include_str!("../../tests/fixtures/gcp-tdx/ubuntu-c3-standard-8.txt"),
            c3_standard(8, 1),
        ),
        (
            include_str!("../../tests/fixtures/gcp-tdx/ubuntu-c3-standard-22.txt"),
            c3_standard(22, 1),
        ),
        (
            include_str!("../../tests/fixtures/gcp-tdx/ubuntu-c3-standard-44.txt"),
            c3_standard(44, 1),
        ),
        (
            include_str!("../../tests/fixtures/gcp-tdx/ubuntu-c3-standard-88.txt"),
            c3_standard(88, 2),
        ),
        (
            include_str!("../../tests/fixtures/gcp-tdx/ubuntu-c3-standard-176.txt"),
            c3_standard(176, 4),
        ),
        (
            include_str!("../../tests/fixtures/gcp-tdx/ubuntu-a3-highgpu-1g.txt"),
            A3_HIGHGPU_1G,
        ),
    ] {
        let boot = load(fixture);
        verify_gcp_tdx_boot(&boot.mrs, &boot.events, &image(&boot), &machine).unwrap();
    }
}

#[test]
fn rejects_unknown_firmware() {
    let mut boot = dstack_boot();
    boot.mrs.mrtd[0] ^= 1;
    let err = verify_gcp_tdx_boot(&boot.mrs, &boot.events, &image(&boot), &C3_4).unwrap_err();
    assert!(
        format!("{err:#}").contains("not a known GCE TDVF build"),
        "{err:#}"
    );
}

#[test]
fn rejects_an_event_log_that_does_not_replay() {
    let mut boot = dstack_boot();
    boot.mrs.rtmr0[0] ^= 1;
    let err = verify_gcp_tdx_boot(&boot.mrs, &boot.events, &image(&boot), &C3_4).unwrap_err();
    assert!(format!("{err:#}").contains("replays to"), "{err:#}");
}

#[test]
fn rejects_host_supplied_inputs() {
    for (event_type, expected) in [
        (EV_EFI_HANDOFF_TABLES2, "TD HOB"),
        (
            EV_EFI_PLATFORM_FIRMWARE_BLOB2,
            "configuration firmware volume",
        ),
        (EV_ACPI_DATA, "ACPI tables do not match"),
        (EV_SEPARATOR, "separator"),
    ] {
        let mut boot = dstack_boot();
        tamper(&mut boot, event_type, vec![0; 48]);
        let err = verify_gcp_tdx_boot(&boot.mrs, &boot.events, &image(&boot), &C3_4).unwrap_err();
        assert!(
            format!("{err:#}").contains(expected),
            "{event_type:#x}: {err:#}"
        );
    }
}

#[test]
fn rejects_unexpected_rtmr0_events() {
    let mut boot = dstack_boot();
    let mut extra = TdxEvent::new(0, 0x8000_0003, String::new(), vec![]);
    extra.digest = vec![0; 48];
    boot.events.push(extra);
    boot.mrs.rtmr0 = measure_log(&boot.events.iter().map(|e| e.digest()).collect::<Vec<_>>());
    let err = verify_gcp_tdx_boot(&boot.mrs, &boot.events, &image(&boot), &C3_4).unwrap_err();
    assert!(
        format!("{err:#}").contains("unexpected RTMR0 event type"),
        "{err:#}"
    );
}

#[test]
fn rejects_a_different_image() {
    let boot = dstack_boot();
    for rtmr in [1, 2] {
        let mut expected = image(&boot);
        let reg = if rtmr == 1 {
            &mut expected.rtmr1
        } else {
            &mut expected.rtmr2
        };
        reg[0] ^= 1;
        let err = verify_gcp_tdx_boot(&boot.mrs, &boot.events, &expected, &C3_4).unwrap_err();
        assert!(
            format!("{err:#}").contains(&format!("RTMR{rtmr} mismatch")),
            "{err:#}"
        );
    }
}

#[test]
fn gpt_event_counts_only_used_entries() {
    let mut disk = vec![0u8; 4 * 512];
    disk[512..520].copy_from_slice(b"EFI PART");
    disk[512 + 12..512 + 16].copy_from_slice(&92u32.to_le_bytes());
    disk[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
    disk[512 + 80..512 + 84].copy_from_slice(&4u32.to_le_bytes());
    disk[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());
    disk[1024] = 1; // first entry has a type GUID, the other three are empty
    let data = gpt_event_data(&disk).unwrap();
    assert_eq!(data.len(), 92 + 8 + 128);
    assert_eq!(data[92..100], 1u64.to_le_bytes());
}

#[test]
fn rejects_a_shape_that_does_not_reproduce_the_tables() {
    let boot = dstack_boot();
    let machine = c3_standard(8, 1);
    let err = verify_gcp_tdx_boot(&boot.mrs, &boot.events, &image(&boot), &machine).unwrap_err();
    assert!(
        format!("{err:#}").contains("ACPI tables do not match"),
        "{err:#}"
    );
}
