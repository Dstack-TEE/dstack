// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

//! Legacy devices behind the ISA bridge: RTC, PS/2 keyboard and mouse,
//! floppy, parallel port, four serial ports and the pen tablet.

use crate::aml::res::*;
use crate::aml::FieldUnit::*;
use crate::aml::*;

/// Serial port `COMn` whose base address lives in `CnAD`.
fn com(n: u8, irq: u8, sta: Term) -> Term {
    let base = format!("C{n}AD");
    device(
        &format!("COM{n}"),
        [
            name("_HID", eisa_id("PNP0501")),
            name("_UID", int(n.into())),
            sta,
            name(
                "CRES",
                resource_template([io(0x0, 0x0, 0x0, 0x0), irq_no_flags(&[irq])]),
            ),
            method(
                "_CRS",
                0,
                [
                    create_word_field(path("CRES"), byte(0x2), "CMIN"),
                    create_word_field(path("CRES"), byte(0x4), "CMAX"),
                    create_byte_field(path("CRES"), byte(0x7), "CLEN"),
                    store(path(&base), path("CMIN")),
                    store(path(&base), path("CMAX")),
                    store(byte(0x8), path("CLEN")),
                    ret(path("CRES")),
                ],
            ),
        ],
    )
}

/// `_STA`: in legacy mode follow the ISA enable bit, otherwise `enable`.
fn legacy_or_enabled(isa_bit: &str, enable: &str) -> Term {
    let present_if = |bit: &str| {
        [
            store(path(bit), local(1)),
            if_(lequal(local(1), zero()), [ret(zero())]),
            else_([ret(byte(0xf))]),
        ]
    };
    method(
        "_STA",
        0,
        [
            store(path("LGCY"), local(0)),
            if_(lequal(local(0), zero()), present_if(isa_bit)),
            else_(present_if(enable)),
        ],
    )
}

/// `_STA`: present only in legacy mode with the ISA enable bit set.
fn legacy_only(isa_bit: &str) -> Term {
    method(
        "_STA",
        0,
        [
            store(path("LGCY"), local(0)),
            if_(
                lequal(local(0), zero()),
                [
                    store(path(isa_bit), local(1)),
                    if_(lequal(local(1), one()), [ret(byte(0xf))]),
                ],
            ),
            ret(zero()),
        ],
    )
}

pub(super) fn build() -> Vec<Term> {
    vec![scope(
        "_SB.PCI0.ISA",
        [
            op_region("ISAE", SYSTEM_IO, word(0xad00), one()),
            field(
                "ISAE",
                0x41,
                &[
                    Named("SERA", 1),
                    Named("SERB", 1),
                    Named("KBDC", 1),
                    Named("WPEN", 1),
                    Named("SERC", 1),
                    Named("SERD", 1),
                    Reserved(1),
                    Named("LGCY", 1),
                ],
            ),
            device(
                "RTC",
                [
                    name("_HID", eisa_id("PNP0B00")),
                    name(
                        "_CRS",
                        resource_template([
                            io(0x70, 0x70, 0x10, 0x2),
                            irq_no_flags(&[8]),
                            io(0x72, 0x72, 0x2, 0x6),
                        ]),
                    ),
                ],
            ),
            device(
                "KBD",
                [
                    name("_HID", eisa_id("PNP0303")),
                    method(
                        "_STA",
                        0,
                        [
                            store(path("LGCY"), local(0)),
                            if_(
                                lequal(local(0), zero()),
                                [
                                    store(path("KBDC"), local(1)),
                                    if_(lequal(local(1), zero()), [ret(zero())]),
                                    else_([ret(byte(0xf))]),
                                ],
                            ),
                            else_([ret(byte(0xf))]),
                        ],
                    ),
                    name(
                        "_CRS",
                        resource_template([
                            io(0x60, 0x60, 0x1, 0x1),
                            io(0x64, 0x64, 0x1, 0x1),
                            irq_no_flags(&[1]),
                        ]),
                    ),
                ],
            ),
            device(
                "MOU",
                [
                    name("_HID", eisa_id("PNP0F13")),
                    method(
                        "_STA",
                        0,
                        [
                            store(path("LGCY"), local(0)),
                            if_(
                                lequal(local(0), zero()),
                                [
                                    store(path("KBDC"), local(1)),
                                    if_(lequal(local(1), zero()), [ret(zero())]),
                                    else_([ret(byte(0xf))]),
                                ],
                            ),
                            else_([ret(byte(0xf))]),
                        ],
                    ),
                    name("_CRS", resource_template([irq_no_flags(&[12])])),
                ],
            ),
            device(
                "FDC0",
                [
                    name("_HID", eisa_id("PNP0700")),
                    method("_STA", 0, [ret(zero())]),
                ],
            ),
            device(
                "LPT",
                [
                    name("_HID", eisa_id("PNP0400")),
                    method("_STA", 0, [ret(zero())]),
                ],
            ),
            name("C1AD", word(0x3f8)),
            name("C2AD", word(0x2f8)),
            name("C3AD", word(0x3e8)),
            name("C4AD", word(0x2e8)),
            com(1, 4, legacy_or_enabled("SERA", "CAEN")),
            com(2, 3, legacy_or_enabled("SERB", "CBEN")),
            com(3, 6, legacy_only("SERC")),
            com(4, 7, legacy_only("SERD")),
            device(
                "PEN",
                [
                    name("_HID", eisa_id("WACF004")),
                    method(
                        "_STA",
                        0,
                        [
                            store(path("LGCY"), local(0)),
                            if_(
                                lequal(local(0), zero()),
                                [
                                    store(path("WPEN"), local(1)),
                                    if_(lequal(local(1), zero()), [ret(zero())]),
                                    else_([ret(byte(0xf))]),
                                ],
                            ),
                            else_([ret(zero())]),
                        ],
                    ),
                    name(
                        "_CRS",
                        resource_template([io(0x200, 0x208, 0x0, 0x8), irq_no_flags(&[7])]),
                    ),
                ],
            ),
        ],
    )]
}
