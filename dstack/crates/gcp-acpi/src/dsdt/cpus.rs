// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

//! CPU hotplug: `CPMA`/`CPST`/`CPEJ` back the per-CPU devices the SSDT
//! declares, and `PRSC` scans the present-CPU bitmap at 0xaf00.

use crate::aml::FieldUnit::*;
use crate::aml::*;

pub(super) fn build() -> Vec<Term> {
    vec![scope(
        "_SB",
        [
            name("MDX2", zero()),
            method(
                "CPMA",
                1,
                [
                    store(deref_of(index(path("CPON"), arg(0), zero())), local(0)),
                    if_(
                        lor(path("MDX2"), lnot(lless(arg(0), byte(0xff)))),
                        [
                            store(
                                // _MAT entry for UIDs above 0xfe; bytes 4..8 and 12..16 take the UID
                                buffer(&[
                                    0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                ]),
                                local(1),
                            ),
                            and(arg(0), byte(0xff), index(local(1), byte(0x4), zero())),
                            and(
                                shift_right(arg(0), byte(0x8), zero()),
                                byte(0xff),
                                index(local(1), byte(0x5), zero()),
                            ),
                            and(
                                shift_right(arg(0), byte(0x10), zero()),
                                byte(0xff),
                                index(local(1), byte(0x6), zero()),
                            ),
                            and(
                                shift_right(arg(0), byte(0x18), zero()),
                                byte(0xff),
                                index(local(1), byte(0x7), zero()),
                            ),
                            store(local(0), index(local(1), byte(0x8), zero())),
                            and(arg(0), byte(0xff), index(local(1), byte(0xc), zero())),
                            and(
                                shift_right(arg(0), byte(0x8), zero()),
                                byte(0xff),
                                index(local(1), byte(0xd), zero()),
                            ),
                            and(
                                shift_right(arg(0), byte(0x10), zero()),
                                byte(0xff),
                                index(local(1), byte(0xe), zero()),
                            ),
                            and(
                                shift_right(arg(0), byte(0x18), zero()),
                                byte(0xff),
                                index(local(1), byte(0xf), zero()),
                            ),
                            ret(local(1)),
                        ],
                    ),
                    store(
                        // Processor Local APIC structure; UID, APIC ID and flags are filled in below
                        buffer(&[0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
                        local(1),
                    ),
                    store(arg(0), index(local(1), byte(0x2), zero())),
                    store(arg(0), index(local(1), byte(0x3), zero())),
                    store(local(0), index(local(1), byte(0x4), zero())),
                    ret(local(1)),
                ],
            ),
            method(
                "CPST",
                1,
                [
                    store(deref_of(index(path("CPON"), arg(0), zero())), local(0)),
                    if_(local(0), [ret(byte(0xf))]),
                    else_([ret(zero())]),
                ],
            ),
            method(
                "CPEJ",
                2,
                [
                    call("DBUG", [string("CPEJ")]),
                    call("DBUG", [arg(0)]),
                    call("DBUG", [arg(1)]),
                    if_(
                        lequal(arg(1), one()),
                        [
                            store(buffer_n(byte(0x80), &[]), local(0)),
                            shift_right(arg(0), byte(0x3), local(1)),
                            and(arg(0), byte(0x7), local(2)),
                            shift_left(one(), local(2), local(3)),
                            store(local(3), index(local(0), local(1), zero())),
                            store(local(0), path("PRS")),
                        ],
                    ),
                    sleep(byte(0xc8)),
                ],
            ),
            op_region("PRST", SYSTEM_IO, word(0xaf00), byte(0x80)),
            field("PRST", 0x1, &[Named("PRS", 1024)]),
            method(
                "PRSC",
                0,
                [
                    store(path("PRS"), local(5)),
                    store(zero(), local(2)),
                    store(zero(), local(0)),
                    while_(
                        lless(local(0), size_of(path("CPON"))),
                        [
                            store(deref_of(index(path("CPON"), local(0), zero())), local(1)),
                            if_(
                                and(local(0), byte(0x7), zero()),
                                [shift_right(local(2), one(), local(2))],
                            ),
                            else_([store(
                                deref_of(index(
                                    local(5),
                                    shift_right(local(0), byte(0x3), zero()),
                                    zero(),
                                )),
                                local(2),
                            )]),
                            and(local(2), one(), local(3)),
                            if_(
                                lnot(lequal(local(1), local(3))),
                                [
                                    store(local(3), index(path("CPON"), local(0), zero())),
                                    if_(lequal(local(3), one()), [call("NTFY", [local(0), one()])]),
                                    else_([call("NTFY", [local(0), byte(0x3)])]),
                                ],
                            ),
                            increment(local(0)),
                        ],
                    ),
                ],
            ),
        ],
    )]
}
