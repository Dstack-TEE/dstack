// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

//! GCE's SSDT: sleep states, the pvpanic device, PCI hotplug slots and one
//! hot-pluggable processor device per vCPU.

use crate::aml::res::*;
use crate::aml::FieldUnit::*;
use crate::aml::*;

/// SSDT body: everything after the 36-byte table header.
pub(crate) fn body(cpu_count: u16) -> Vec<u8> {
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
            name("PCHP", one()),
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
    let cpu = |i: u16| format!("C{i:03X}");
    let processors = (0..cpu_count).map(|i| {
        scope(
            "_SB",
            [device(
                &cpu(i),
                [
                    name("_HID", string("ACPI0007")),
                    name("_UID", word(i)),
                    method("_MAT", 0, [ret(call("CPMA", [path("_UID")]))]),
                    method("_STA", 0, [ret(call("CPST", [path("_UID")]))]),
                    method("_EJ0", 1, [call("CPEJ", [path("_UID"), arg(0)])]),
                ],
            )],
        )
    });
    let present = scope(
        "_SB",
        [name(
            "CPON",
            package((0..cpu_count).map(|_| one()).collect()),
        )],
    );
    let notify_cpu = scope(
        "_SB",
        [method(
            "NTFY",
            2,
            (0..cpu_count).map(|i| if_(lequal(arg(0), word(i)), [notify(path(&cpu(i)), arg(1))])),
        )],
    );
    [externals, sleep_states, pvpanic, pci_hotplug]
        .into_iter()
        .chain(processors)
        .chain([present, notify_cpu])
        .flatten()
        .collect()
}
