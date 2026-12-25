// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use dstack_types::{NumaNodeConfig, RootBusDevice};

use super::*;

type Change = fn(&mut Machine);

/// The ACPI blobs of a machine with GPUs behind a NUMA expander, in which every
/// input can change on its own. Written without the builder, so that a new
/// input does not compile until it is considered here.
fn acpi_blobs(change: Change) -> [Vec<u8>; 3] {
    let mut machine = Machine {
        cpu_count: 4,
        memory_size: 2 << 30,
        firmware: "",
        kernel: "",
        initrd: "",
        kernel_cmdline: "",
        two_pass_add_pages: None,
        normalized_setup_header: false,
        pic: None,
        qemu_version: Some("9.2.1".into()),
        smm: false,
        pci_hole64_size: None,
        hugepages: true,
        numa_nodes: &[],
        num_gpus: 2,
        num_nvswitches: 0,
        num_nics: 1,
        num_verity_volumes: 0,
        extra_root_devices: &[],
        swtpm: false,
        hotplug_off: true,
        root_verity: true,
        host_share_mode: "9p".into(),
        ovmf_variant: OvmfVariant::default(),
    };
    change(&mut machine);
    let tables = machine.build_tables().unwrap();
    [tables.loader, tables.rsdp, tables.tables]
}

#[test]
fn acpi_notes_name_the_inputs_that_change_each_event() {
    // The ACPI inputs `run_diagnose` takes from the VmConfig, in the order of
    // the notes; it fixes smm and root_verity.
    let inputs: [(&str, Change); 14] = [
        ("cpu_count", |m| m.cpu_count = 8),
        ("hotplug_off", |m| m.hotplug_off = false),
        ("num_gpus", |m| m.num_gpus = 0),
        ("num_nvswitches", |m| m.num_nvswitches = 1),
        ("num_nics", |m| m.num_nics = 2),
        ("num_verity_volumes", |m| m.num_verity_volumes = 1),
        ("hugepages", |m| m.hugepages = false),
        ("numa_nodes", |m| {
            m.numa_nodes = &[NumaNodeConfig { pxb_bus: None }]
        }),
        ("extra_root_devices", |m| {
            m.extra_root_devices = &[RootBusDevice::Endpoint]
        }),
        ("qemu_version", |m| m.qemu_version = Some("10.2.1".into())),
        ("memory_size", |m| m.memory_size = 1 << 30),
        ("pic", |m| m.pic = Some(true)),
        ("pci_hole64_size", |m| m.pci_hole64_size = Some(1 << 40)),
        ("host_share_mode", |m| m.host_share_mode = "vhd".into()),
    ];
    let base = acpi_blobs(|_| {});
    let (mut all, mut tables_only) = (vec![], vec![]);
    for (input, change) in inputs {
        let blobs = acpi_blobs(change);
        match [0, 1, 2].map(|i| blobs[i] != base[i]) {
            [true, true, true] => all.push(input),
            [false, false, true] => tables_only.push(input),
            moved => assert_eq!(moved, [false; 3], "{input}"),
        }
    }
    let (all, tables_only) = (all.join(", "), tables_only.join(", "));
    let notes = rtmr0_labels(OvmfVariant::default());
    for expected in [
        ("acpi_loader", &*format!("varies-with: {all}")),
        ("acpi_rsdp", "same as acpi_loader"),
        (
            "acpi_tables",
            &*format!("same as acpi_loader, plus: {tables_only}"),
        ),
    ] {
        assert!(notes.contains(&expected), "{expected:?} not in {notes:#?}");
    }
}
