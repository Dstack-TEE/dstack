// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

//! PIIX-style chipset functions on PCI0: VGA, the PX13 power-management
//! function and the ISA bridge.

use crate::aml::FieldUnit::*;
use crate::aml::*;

pub(super) fn build() -> Vec<Term> {
    vec![
        scope(
            "_SB.PCI0",
            [device(
                "VGA",
                [
                    name("_ADR", dword(0x20000)),
                    op_region("PCIC", PCI_CONFIG, zero(), byte(0x4)),
                    field("PCIC", 0x3, &[Named("VEND", 32)]),
                    method("_S1D", 0, [ret(zero())]),
                    method("_S2D", 0, [ret(zero())]),
                    method(
                        "_S3D",
                        0,
                        [
                            if_(lequal(path("VEND"), dword(0x1001b36)), [ret(byte(0x3))]),
                            else_([ret(zero())]),
                        ],
                    ),
                ],
            )],
        ),
        scope(
            "_SB.PCI0",
            [device(
                "PX13",
                [
                    name("_ADR", dword(0x10003)),
                    op_region("P13C", PCI_CONFIG, zero(), byte(0xff)),
                ],
            )],
        ),
        scope(
            "_SB.PCI0",
            [device(
                "ISA",
                [
                    name("_ADR", dword(0x10000)),
                    op_region("P40C", PCI_CONFIG, byte(0x60), byte(0x4)),
                    field(
                        "^PX13.P13C",
                        0x0,
                        &[
                            Reserved(760),
                            Reserved(7),
                            Named("LPEN", 1),
                            Reserved(56),
                            Reserved(3),
                            Named("CAEN", 1),
                            Reserved(3),
                            Named("CBEN", 1),
                        ],
                    ),
                    name("FDEN", zero()),
                ],
            )],
        ),
    ]
}
