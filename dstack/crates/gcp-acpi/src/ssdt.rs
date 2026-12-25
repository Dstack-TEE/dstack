// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

//! GCE's SSDT: sleep states, the pvpanic device, PCI hotplug slots and one
//! hot-pluggable processor device per vCPU, named and numbered by APIC ID.

use crate::aml::res::*;
use crate::aml::FieldUnit::*;
use crate::aml::*;
use crate::MachineConfig;

/// SSDT body: everything after the 36-byte table header.
pub(crate) fn body(config: &MachineConfig) -> Vec<u8> {
    let externals = if_(
        zero(),
        [
            external("\\_SB.PCI0", DEVICE_OBJ, 0),
            external("\\_SB.PCI0.ISA", DEVICE_OBJ, 0),
            external("\\_SB.PCI0.PCEJ", METHOD_OBJ, 1),
        ],
    );
    let sleep_states = scope(
        "\\",
        [
            name("_S3", package(vec![one(), one(), zero(), zero()])),
            name("_S4", package(vec![zero(), zero(), zero(), zero()])),
            name("_S5", package(vec![zero(), zero(), zero(), zero()])),
        ],
    );
    let pvpanic = scope(
        "\\_SB.PCI0.ISA",
        [device(
            "PEVT",
            [
                name("_HID", string("QEMU0001")),
                name("PEST", word(0x0505)),
                op_region("PEOR", SYSTEM_IO, path("PEST"), one()),
                field("PEOR", 0x01, &[Named("PEPT", 8)]),
                method(
                    "_STA",
                    0,
                    [
                        store(path("PEST"), local(0)),
                        if_(lequal(local(0), zero()), [ret(zero())]),
                        else_([ret(byte(0x0f))]),
                    ],
                ),
                method("RDPT", 0, [store(path("PEPT"), local(0)), ret(local(0))]),
                method("WRPT", 1, [store(arg(0), path("PEPT"))]),
                name("_CRS", resource_template([io(0, 0, 1, 1)])),
                create_word_field(path("_CRS"), byte(2), "IOMN"),
                create_word_field(path("_CRS"), byte(4), "IOMX"),
                method(
                    "_INI",
                    0,
                    [
                        store(path("PEST"), path("IOMN")),
                        store(path("PEST"), path("IOMX")),
                    ],
                ),
            ],
        )],
    );
    let slot = |s: u8| format!("S{s:02X}");
    let slots = 1..0x20u8;
    let pci_hotplug = scope(
        "_SB",
        [
            method("MNOT", 2, []),
            // PCI hotplug is off when a GPU sits behind a second root bridge.
            name("PCHP", if config.gpu { zero() } else { one() }),
            if_(
                path("PCHP"),
                [scope(
                    "PCI0",
                    slots
                        .clone()
                        .map(|s| {
                            device(
                                &slot(s),
                                [
                                    name("_SUN", int(s.into())),
                                    name("_ADR", dword(u32::from(s) << 16)),
                                    method(
                                        "NOEJ",
                                        1,
                                        [if_(
                                            lequal(arg(0), one()),
                                            [call("PCEJ", [path("_SUN")])],
                                        )],
                                    ),
                                ],
                            )
                        })
                        .chain([method(
                            "PCNT",
                            2,
                            slots.map(|s| {
                                if_(
                                    lequal(arg(0), int(s.into())),
                                    [notify(path(&slot(s)), arg(1))],
                                )
                            }),
                        )]),
                )],
            ),
        ],
    );
    let ids: Vec<u16> = config.cpus().map(|(id, _)| id).collect();
    let cpu = |id: u16| format!("C{id:03X}");
    let processors = ids.iter().map(|&id| {
        scope(
            "_SB",
            [device(
                &cpu(id),
                [
                    name("_HID", string("ACPI0007")),
                    name("_UID", word(id)),
                    method("_MAT", 0, [ret(call("CPMA", [path("_UID")]))]),
                    method("_STA", 0, [ret(call("CPST", [path("_UID")]))]),
                    method("_EJ0", 1, [call("CPEJ", [path("_UID"), arg(0)])]),
                ],
            )],
        )
    });
    // Indexed by APIC ID: the IDs between sockets are absent.
    let present = scope(
        "_SB",
        [name(
            "CPON",
            package(
                (0..=config.max_apic_id())
                    .map(|id| if ids.contains(&id) { one() } else { zero() })
                    .collect(),
            ),
        )],
    );
    let notify_cpu = scope(
        "_SB",
        [method(
            "NTFY",
            2,
            ids.iter()
                .map(|&id| if_(lequal(arg(0), word(id)), [notify(path(&cpu(id)), arg(1))])),
        )],
    );
    [externals, sleep_states, pvpanic, pci_hotplug]
        .into_iter()
        .chain(processors)
        .chain([present, notify_cpu])
        .flatten()
        .collect()
}
