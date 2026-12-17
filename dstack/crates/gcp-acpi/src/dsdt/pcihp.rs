// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

//! PCI hotplug registers (0xae00/0xae08) and the `PCEJ`/`PCNF` methods the
//! SSDT slot objects call.

use crate::aml::FieldUnit::*;
use crate::aml::*;

pub(super) fn build() -> Vec<Term> {
    vec![scope(
        "_SB.PCI0",
        [
            op_region("PCST", SYSTEM_IO, word(0xae00), byte(0x8)),
            field("PCST", 0x43, &[Named("PCIU", 32), Named("PCID", 32)]),
            op_region("SEJ", SYSTEM_IO, word(0xae08), byte(0x4)),
            field("SEJ", 0x43, &[Named("B0EJ", 32)]),
            method("PCEJ", 1, [shift_left(one(), arg(0), path("B0EJ"))]),
            method(
                "PCNF",
                0,
                [
                    store(zero(), local(0)),
                    while_(
                        lless(local(0), byte(0x1f)),
                        [
                            increment(local(0)),
                            if_(
                                and(path("PCIU"), shift_left(one(), local(0), zero()), zero()),
                                [call("PCNT", [local(0), one()])],
                            ),
                            if_(
                                and(path("PCID"), shift_left(one(), local(0), zero()), zero()),
                                [call("PCNT", [local(0), byte(0x3)])],
                            ),
                        ],
                    ),
                ],
            ),
        ],
    )]
}
