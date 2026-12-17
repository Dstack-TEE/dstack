// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

//! PCI interrupt link devices: `LNKA`..`LNKD` route through the PIIX PIRQ
//! registers `PRQ0`..`PRQ3`, `LNKS` is the fixed SCI link.

use crate::aml::res::*;
use crate::aml::FieldUnit::*;
use crate::aml::*;

/// `LNKx` backed by PIRQ register `PRQn`.
fn pirq_link(n: u8) -> Term {
    let prq = format!("PRQ{n}");
    let prq = || path(&prq);
    device(
        &format!("LNK{}", (b'A' + n) as char),
        [
            name("_HID", eisa_id("PNP0C0F")),
            name("_UID", int(n.into())),
            name(
                "_PRS",
                resource_template([interrupt_level_shared(&[5, 10, 11])]),
            ),
            method("_STA", 0, [ret(call("IQST", [prq()]))]),
            method("_DIS", 0, [or(prq(), byte(0x80), prq())]),
            method("_CRS", 0, [ret(call("IQCR", [prq()]))]),
            method(
                "_SRS",
                1,
                [
                    create_dword_field(arg(0), byte(0x5), "PRRI"),
                    store(path("PRRI"), prq()),
                ],
            ),
        ],
    )
}

pub(super) fn build() -> Vec<Term> {
    let links = (0..4).map(pirq_link);
    let rest = [
        field(
            "PCI0.ISA.P40C",
            0x1,
            &[
                Named("PRQ0", 8),
                Named("PRQ1", 8),
                Named("PRQ2", 8),
                Named("PRQ3", 8),
            ],
        ),
        method(
            "IQST",
            1,
            [
                if_(and(byte(0x80), arg(0), zero()), [ret(byte(0x9))]),
                ret(byte(0xb)),
            ],
        ),
        name("PRR0", resource_template([interrupt_level_shared(&[0])])),
        serialized_method(
            "IQCR",
            1,
            [
                create_dword_field(path("PRR0"), byte(0x5), "PRRI"),
                if_(lless(arg(0), byte(0x80)), [store(arg(0), path("PRRI"))]),
                ret(path("PRR0")),
            ],
        ),
        device(
            "LNKS",
            [
                name("_HID", eisa_id("PNP0C0F")),
                name("_UID", byte(0x4)),
                name("_PRS", resource_template([interrupt_level_shared(&[9])])),
                method("_STA", 0, [ret(byte(0xb))]),
                method("_DIS", 0, []),
                method("_CRS", 0, [ret(path("_PRS"))]),
                method("_SRS", 1, []),
            ],
        ),
    ];
    vec![scope("_SB", links.chain(rest))]
}
