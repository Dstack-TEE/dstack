// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

//! Memory hotplug registers at 0xaf80 and the `M*` methods that serve them.

use crate::aml::res::*;
use crate::aml::FieldUnit::*;
use crate::aml::*;

pub(super) fn build() -> Vec<Term> {
    vec![scope(
        "_SB",
        [
            mutex("MMTX", 0),
            op_region("MOR", SYSTEM_IO, word(0xaf80), byte(0x80)),
            field(
                "MOR",
                0x3,
                &[
                    Named("MHPE", 32),
                    Named("MCNT", 32),
                    Named("MSEL", 32),
                    Named("MFLG", 32),
                    Named("MBL", 32),
                    Named("MBH", 32),
                    Named("MLL", 32),
                    Named("MLH", 32),
                    Named("MPDI", 32),
                    Named("MOSE", 32),
                    Named("MOSC", 32),
                ],
            ),
            method(
                "MSTA",
                1,
                [
                    store(zero(), local(0)),
                    acquire(path("MMTX"), 0xffff),
                    store(arg(0), path("MSEL")),
                    if_(
                        land(
                            lnot(lequal(and(path("MFLG"), one(), zero()), zero())),
                            lequal(and(path("MFLG"), byte(0x4), zero()), zero()),
                        ),
                        [store(byte(0xf), local(0))],
                    ),
                    release(path("MMTX")),
                    ret(local(0)),
                ],
            ),
            method(
                "MCRS",
                1,
                [
                    store(
                        resource_template([qword_address(
                            MEMORY_RANGE,
                            0x3,
                            [0x0, 0x0, 0xfffffffffffffffe, 0x0, 0xffffffffffffffff],
                        )]),
                        local(0),
                    ),
                    create_dword_field(local(0), byte(0xe), "MINL"),
                    create_dword_field(local(0), byte(0x12), "MINH"),
                    create_dword_field(local(0), byte(0x16), "MAXL"),
                    create_dword_field(local(0), byte(0x1a), "MAXH"),
                    create_dword_field(local(0), byte(0x26), "LENL"),
                    create_dword_field(local(0), byte(0x2a), "LENH"),
                    acquire(path("MMTX"), 0xffff),
                    store(arg(0), path("MSEL")),
                    store(path("MBL"), path("MINL")),
                    store(path("MBH"), path("MINH")),
                    store(path("MLL"), path("LENL")),
                    store(path("MLH"), path("LENH")),
                    add(path("MINL"), path("LENL"), path("MAXL")),
                    add(path("MINH"), path("LENH"), path("MAXH")),
                    if_(
                        or(
                            lless(path("MAXL"), path("MINL")),
                            lless(path("MAXL"), path("LENL")),
                            zero(),
                        ),
                        [add(path("MAXH"), one(), path("MAXH"))],
                    ),
                    subtract(path("MAXL"), one(), path("MAXL")),
                    if_(
                        lequal(path("MAXL"), ones()),
                        [subtract(path("MAXH"), one(), path("MAXH"))],
                    ),
                    call("DBUG", [string("MCRS")]),
                    call("DBUG", [arg(0)]),
                    call("DBUG", [path("MINL")]),
                    call("DBUG", [path("MINH")]),
                    call("DBUG", [path("MAXL")]),
                    call("DBUG", [path("MAXH")]),
                    call("DBUG", [path("LENL")]),
                    call("DBUG", [path("LENH")]),
                    release(path("MMTX")),
                    ret(local(0)),
                ],
            ),
            method(
                "MPXM",
                1,
                [
                    acquire(path("MMTX"), 0xffff),
                    store(arg(0), path("MSEL")),
                    store(path("MPDI"), local(0)),
                    call("DBUG", [string("MPXM")]),
                    call("DBUG", [arg(0)]),
                    call("DBUG", [local(0)]),
                    release(path("MMTX")),
                    ret(local(0)),
                ],
            ),
            method(
                "MOST",
                4,
                [
                    acquire(path("MMTX"), 0xffff),
                    store(arg(0), path("MSEL")),
                    store(arg(1), path("MOSE")),
                    store(arg(2), path("MOSC")),
                    call("DBUG", [string("MOST")]),
                    call("DBUG", [arg(0)]),
                    call("DBUG", [arg(1)]),
                    call("DBUG", [arg(2)]),
                    call("DBUG", [arg(3)]),
                    release(path("MMTX")),
                ],
            ),
            method(
                "MEJ0",
                2,
                [
                    acquire(path("MMTX"), 0xffff),
                    call("DBUG", [string("MEJ0")]),
                    call("DBUG", [arg(0)]),
                    call("DBUG", [arg(1)]),
                    if_(
                        lequal(arg(1), one()),
                        [store(arg(0), path("MSEL")), store(byte(0x4), path("MFLG"))],
                    ),
                    release(path("MMTX")),
                    sleep(byte(0xc8)),
                ],
            ),
            method(
                "MSCA",
                0,
                [
                    acquire(path("MMTX"), 0xffff),
                    call("DBUG", [string("MSCA")]),
                    store(path("MCNT"), local(0)),
                    store(zero(), local(1)),
                    while_(
                        lless(local(1), local(0)),
                        [
                            store(local(1), path("MSEL")),
                            store(path("MFLG"), local(2)),
                            if_(
                                lnot(lequal(and(local(2), byte(0x2), zero()), zero())),
                                [
                                    call("DBUG", [string("MSCA --> MNOT")]),
                                    call("DBUG", [local(1)]),
                                    call("MNOT", [local(1), one()]),
                                    store(byte(0x2), path("MFLG")),
                                ],
                            ),
                            add(local(1), one(), local(1)),
                        ],
                    ),
                    release(path("MMTX")),
                ],
            ),
        ],
    )]
}
