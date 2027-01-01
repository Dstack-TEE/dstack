// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

//! `Scope (_SB)`: the PCI host bridges. PCI0 carries the legacy I/O and VGA
//! ranges; a GPU sits behind a second bridge, PR01, that owns buses 1-255.
//!
//! `_CRS` is assembled at runtime from named integers whose initial values
//! (0x80..0x9d) are placeholders; the firmware overwrites them with the windows
//! it assigned, as directed by GCE's vendor loader commands (see
//! [`super::PCI_WINDOW_NAMES`]).

use crate::aml::res::*;
use crate::aml::*;

/// Names of the host bridges, in the order GCE's loader patches them.
pub(crate) fn names(gpu: bool) -> impl Iterator<Item = &'static str> {
    ["PCI0"].into_iter().chain(gpu.then_some("PR01"))
}

/// PCI0 and the scope-level switches its `_CRS` and `_OSC` read.
pub(super) fn build(gpu: bool) -> Vec<Term> {
    vec![scope(
        "_SB",
        [
            name("POSC", zero()),
            name("ZBR", zero()),
            host_bridge(true, gpu),
        ],
    )]
}

/// PR01, appended at the end of the DSDT.
pub(super) fn extra_root() -> Vec<Term> {
    vec![scope("_SB", [host_bridge(false, true)])]
}

fn host_bridge(primary: bool, gpu: bool) -> Term {
    let (identity, cres, (bus_start, bus_end)) = if primary {
        (
            [("_UID", one()), ("_BBN", zero()), ("_PXM", zero())],
            vec![
                word_address(BUS_NUMBER_RANGE, 0x0, [0; 5]),
                io(0x0, 0x0, 0x1, 0x0),
                word_address(IO_RANGE, 0x3, [0; 5]),
                word_address(IO_RANGE, 0x3, [0x0, 0x0, 0xfff, 0x0, 0x1000]),
                word_address(IO_RANGE, 0x3, [0; 5]),
                word_address(IO_RANGE, 0x3, [0x0, 0xa000, 0xbfff, 0x0, 0x2000]),
                dword_address(MEMORY_RANGE, 0x3, [0; 5]),
                dword_address(MEMORY_RANGE, 0x1, [0; 5]),
            ],
            (0, if gpu { 0 } else { 0xff }),
        )
    } else {
        (
            [("_UID", byte(2)), ("_BBN", byte(1)), ("_PXM", byte(0))],
            vec![
                word_address(BUS_NUMBER_RANGE, 0x0, [0; 5]),
                word_address(IO_RANGE, 0x3, [0; 5]),
                dword_address(MEMORY_RANGE, 0x1, [0; 5]),
            ],
            (1, 0xff),
        )
    };
    // Offsets in CRES of the `_MIN` of the I/O window and the first MMIO window.
    let (io_window, mmio_window) = if primary { (0x40, 0x7c) } else { (0x18, 0x2a) };
    // Eleven 32-bit MMIO windows `PWSn`..`PWEn`, placeholders 0x86..0x9b.
    let windows = (0..11u32).flat_map(|i| {
        [
            name(&format!("PWS{i:X}"), dword(0x86 + 2 * i)),
            name(&format!("PWE{i:X}"), dword(0x87 + 2 * i)),
        ]
    });
    let legacy_names = [
        name("PPCI", word(0xcf8)),
        name("VGAS", dword(0xa0000)),
        name("VGAL", dword(0x20000)),
    ];
    let mut crs = vec![
        create_word_field(path("CRES"), byte(0x8), "BS32"),
        create_word_field(path("CRES"), byte(0xa), "BE32"),
        create_word_field(path("CRES"), byte(0xe), "BL32"),
        store(path("PBBS"), path("BS32")),
        store(path("PBBE"), path("BE32")),
        add(
            subtract(path("PBBE"), path("PBBS"), zero()),
            one(),
            path("BL32"),
        ),
    ];
    if primary {
        crs.extend(legacy_io_crs());
    }
    crs.extend([
        create_word_field(path("CRES"), byte(io_window), "IS32"),
        create_word_field(path("CRES"), byte(io_window + 2), "IE32"),
        create_word_field(path("CRES"), byte(io_window + 6), "IL32"),
        store(path("PBIS"), path("IS32")),
        store(path("PBIE"), path("IE32")),
        add(
            subtract(path("PBIE"), path("PBIS"), zero()),
            one(),
            path("IL32"),
        ),
        zero_if_empty("IS32", "IE32", "IL32"),
    ]);
    if primary {
        crs.extend(vga_crs());
    }
    crs.extend([
        create_dword_field(path("CRES"), byte(mmio_window), "PS32"),
        create_dword_field(path("CRES"), byte(mmio_window + 4), "PE32"),
        create_dword_field(path("CRES"), byte(mmio_window + 0xc), "PL32"),
        if_(
            lnot(lequal(path("PWS0"), zero())),
            assign_window("PWS0", "PWE0", "PS32", "PE32", "PL32"),
        ),
        else_(assign_window("PB0S", "PB0E", "PS32", "PE32", "PL32")),
        zero_if_empty("PS32", "PE32", "PL32"),
        store(path("CRES"), local(0)),
        create_dword_field(path("CRWM"), byte(0xa), "RS32"),
        create_dword_field(path("CRWM"), byte(0xe), "RE32"),
        create_dword_field(path("CRWM"), byte(0x16), "RL32"),
    ]);
    crs.extend((1..11).map(|i| {
        let (start, end) = (format!("PWS{i:X}"), format!("PWE{i:X}"));
        let mut body = assign_window(&start, &end, "RS32", "RE32", "RL32");
        body.push(concatenate_res_template(local(0), path("CRWM"), local(0)));
        if_(lnot(lequal(path(&start), zero())), body)
    }));
    crs.extend([
        if_(lequal(path("PB1V"), zero()), [ret(local(0))]),
        create_qword_field(path("CR64"), byte(0xe), "PS64"),
        create_qword_field(path("CR64"), byte(0x16), "PE64"),
        create_qword_field(path("CR64"), byte(0x26), "PL64"),
        store(path("PB1S"), path("PS64")),
        store(path("PB1E"), path("PE64")),
        store(path("PB1L"), path("PL64")),
        concatenate_res_template(local(0), path("CR64"), local(0)),
        ret(local(0)),
    ]);

    device(
        if primary { "PCI0" } else { "PR01" },
        [name("_HID", eisa_id("PNP0A03"))]
            .into_iter()
            .chain(identity.map(|(n, v)| name(n, v)))
            .chain([
                name("CRES", resource_template(cres)),
                name(
                    "CRWM",
                    resource_template([dword_address(MEMORY_RANGE, 0x1, [0; 5])]),
                ),
                name(
                    "CR64",
                    resource_template([qword_address(MEMORY_RANGE, 0x3, [0; 5])]),
                ),
                name("PBBS", word(bus_start)),
                name("PBBE", word(bus_end)),
                name("PBIS", word(0x9c)),
                name("PBIE", word(0x9d)),
                name("PB0S", dword(0x80)),
                name("PB0E", dword(0x81)),
            ])
            .chain(windows)
            .chain([
                name("PB1V", byte(0x82)),
                name("PB1S", qword(0x83)),
                name("PB1E", qword(0x84)),
                name("PB1L", qword(0x85)),
            ])
            .chain(legacy_names.into_iter().filter(|_| primary))
            .chain([method("_CRS", 0, crs), osc(), prt(primary)]),
    )
}

/// `(start, end) -> (min, max, len)` of a resource descriptor.
fn assign_window(start: &str, end: &str, min: &str, max: &str, len: &str) -> Vec<Term> {
    vec![
        store(path(start), path(min)),
        store(path(end), path(max)),
        add(subtract(path(end), path(start), zero()), one(), path(len)),
    ]
}

/// Drop an unassigned window unless `ZBR` asks to keep zero-based ranges.
fn zero_if_empty(min: &str, max: &str, len: &str) -> Term {
    if_(
        land(
            lnot(path("ZBR")),
            land(lequal(path(min), zero()), lequal(path(max), zero())),
        ),
        [store(zero(), path(len))],
    )
}

/// PCI0's legacy I/O: ports below the config ports, the config ports, and
/// the ports above them up to 0xfff.
fn legacy_io_crs() -> Vec<Term> {
    vec![
        create_word_field(path("CRES"), byte(0x20), "LMIN"),
        create_word_field(path("CRES"), byte(0x22), "LMAX"),
        create_word_field(path("CRES"), byte(0x26), "LLEN"),
        store(zero(), path("LMIN")),
        subtract(path("PPCI"), one(), path("LMAX")),
        store(path("PPCI"), path("LLEN")),
        create_word_field(path("CRES"), byte(0x12), "PMIN"),
        create_word_field(path("CRES"), byte(0x14), "PMAX"),
        create_byte_field(path("CRES"), byte(0x17), "PLEN"),
        store(path("PPCI"), path("PMIN")),
        store(path("PPCI"), path("PMAX")),
        store(byte(0x8), path("PLEN")),
        create_word_field(path("CRES"), byte(0x30), "CMIN"),
        create_word_field(path("CRES"), byte(0x32), "CMAX"),
        create_word_field(path("CRES"), byte(0x36), "CLEN"),
        add(path("PMIN"), path("PLEN"), path("CMIN")),
        add(
            subtract(path("CMAX"), path("CMIN"), zero()),
            one(),
            path("CLEN"),
        ),
    ]
}

/// PCI0's legacy VGA memory window.
fn vga_crs() -> Vec<Term> {
    vec![
        create_dword_field(path("CRES"), byte(0x62), "FMIN"),
        create_dword_field(path("CRES"), byte(0x66), "FMAX"),
        create_dword_field(path("CRES"), byte(0x6e), "FLEN"),
        store(path("VGAS"), path("FMIN")),
        subtract(add(path("VGAS"), path("VGAL"), zero()), one(), path("FMAX")),
        store(path("VGAL"), path("FLEN")),
    ]
}

fn osc() -> Term {
    if_(
        path("POSC"),
        [
            name("SUPP", zero()),
            name("CTRL", zero()),
            serialized_method(
                "_OSC",
                4,
                [
                    create_dword_field(arg(3), zero(), "CDW1"),
                    if_(
                        lequal(
                            arg(0),
                            // PCI Express host bridge _OSC
                            uuid(0x33db4d5b_1ff7_401c_9657_7441c03dd766),
                        ),
                        [
                            create_dword_field(arg(3), byte(0x4), "CDW2"),
                            create_dword_field(arg(3), byte(0x8), "CDW3"),
                            store(path("CDW2"), path("SUPP")),
                            store(path("CDW3"), path("CTRL")),
                            and(path("CTRL"), byte(0x1f), path("CTRL")),
                            if_(
                                lnot(lequal(arg(1), one())),
                                [or(path("CDW1"), byte(0x8), path("CDW1"))],
                            ),
                            if_(
                                lnot(lequal(path("CDW3"), path("CTRL"))),
                                [or(path("CDW1"), byte(0x10), path("CDW1"))],
                            ),
                            store(path("CTRL"), path("CDW3")),
                            ret(arg(3)),
                        ],
                    ),
                    else_([or(path("CDW1"), byte(0x4), path("CDW1")), ret(arg(3))]),
                ],
            ),
        ],
    )
}

/// Swizzled INTx routing for 32 slots. PCI0 routes slot 1 INTA, the PIIX
/// function, to the dedicated `LNKS`.
fn prt(primary: bool) -> Term {
    const LINKS: [&str; 4] = ["LNKA", "LNKB", "LNKC", "LNKD"];
    let routes = (0..32u32).flat_map(|slot| {
        (0..4u8).map(move |pin| {
            let address = if slot == 0 {
                word(0xffff)
            } else {
                dword(slot << 16 | 0xffff)
            };
            let pin_term = match pin {
                0 => zero(),
                1 => one(),
                _ => byte(pin),
            };
            let link = if primary && slot == 1 && pin == 0 {
                "LNKS"
            } else {
                LINKS[(slot as usize + pin as usize + 3) % 4]
            };
            package(vec![address, pin_term, path(link), zero()])
        })
    });
    name("_PRT", package(routes.collect()))
}
