// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

//! `Scope (_GPE)`: general-purpose event handlers.

use crate::aml::*;

pub(super) fn build() -> Vec<Term> {
    vec![scope(
        "_GPE",
        [
            name("_HID", string("ACPI0006")),
            method("_L00", 0, []),
            method("_E01", 0, [path("\\_SB.PCI0.PCNF")]),
            method("_E02", 0, [path("\\_SB.PRSC")]),
            method("_E03", 0, [path("\\_SB.MSCA")]),
            method(
                "_L04",
                0,
                [if_(
                    path("\\_SB.ADEN"),
                    [notify(path("\\_SB.ACAD"), byte(0x80))],
                )],
            ),
            method("_L05", 0, []),
            method("_L06", 0, []),
            method("_L07", 0, []),
            method("_L08", 0, []),
            method("_L09", 0, []),
            method("_L0A", 0, []),
            method("_L0B", 0, []),
            method("_L0C", 0, []),
            method("_L0D", 0, []),
            method("_L0E", 0, []),
            method("_L0F", 0, []),
        ],
    )]
}
