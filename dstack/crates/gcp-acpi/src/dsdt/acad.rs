// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

//! The AC adapter device (`ACAD`) and its status register at 0xae10.

use crate::aml::FieldUnit::*;
use crate::aml::*;

/// GPU shapes report no AC adapter.
pub(super) fn build(enabled: bool) -> Vec<Term> {
    vec![scope(
        "_SB",
        [
            name("ADEN", if enabled { one() } else { zero() }),
            if_(
                path("ADEN"),
                [
                    op_region("ACST", SYSTEM_IO, word(0xae10), byte(0x4)),
                    field("ACST", 0x3, &[Named("ACIN", 32)]),
                    device(
                        "ACAD",
                        [
                            name("_HID", string("ACPI0003")),
                            method("_STA", 0, [ret(byte(0xf))]),
                            method("_PSR", 0, [ret(path("ACIN"))]),
                        ],
                    ),
                ],
            ),
        ],
    )]
}
