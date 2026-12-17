// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

//! `Scope (\\)`: the debug port at 0x402 and the `DBUG` string writer.

use crate::aml::FieldUnit::*;
use crate::aml::*;

pub(super) fn build() -> Vec<Term> {
    vec![scope(
        "\\",
        [
            op_region("DBG", SYSTEM_IO, word(0x402), one()),
            field("DBG", 0x1, &[Named("DBGB", 8)]),
            method(
                "DBUG",
                1,
                [
                    to_hex_string(arg(0), local(0)),
                    to_buffer(local(0), local(0)),
                    subtract(size_of(local(0)), one(), local(1)),
                    store(zero(), local(2)),
                    while_(
                        lless(local(2), local(1)),
                        [
                            store(deref_of(index(local(0), local(2), zero())), path("DBGB")),
                            increment(local(2)),
                        ],
                    ),
                    store(byte(0xa), path("DBGB")),
                ],
            ),
        ],
    )]
}
