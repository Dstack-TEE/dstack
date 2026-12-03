// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

//! A small AML encoder whose terms are plain byte vectors.
//!
//! GCE emits fixed-width integers in places where `acpi_tables` would pick the
//! shortest encoding, so integer width is always chosen explicitly here:
//! [`int`] is the shortest form, [`byte`]/[`word`]/[`dword`]/[`qword`] are
//! fixed. Every other helper mirrors the ASL operator of the same name.

pub(crate) type Term = Vec<u8>;

fn concat(parts: impl IntoIterator<Item = Term>) -> Term {
    parts.into_iter().flatten().collect()
}

/// `PkgLength` (ACPI 6.5 §20.2.4) for `len` bytes that follow it.
fn pkg_length(len: usize) -> Term {
    let mut total = len + 1;
    loop {
        let enc = if total < 0x40 {
            vec![total as u8]
        } else {
            let follow = if total < 0x1000 {
                1
            } else if total < 0x10_0000 {
                2
            } else {
                3
            };
            let mut enc = vec![((follow << 6) as u8) | (total & 0xf) as u8];
            enc.extend((0..follow).map(|i| (total >> (4 + 8 * i)) as u8));
            enc
        };
        if enc.len() + len == total {
            return enc;
        }
        total = enc.len() + len;
    }
}

/// A `FieldElement` bit length: a `PkgLength` that does not count itself.
fn field_length(bits: usize) -> Term {
    if bits < 0x40 {
        return vec![bits as u8];
    }
    let follow = if bits < 0x1000 { 1 } else { 2 };
    let mut enc = vec![((follow << 6) as u8) | (bits & 0xf) as u8];
    enc.extend((0..follow).map(|i| (bits >> (4 + 8 * i)) as u8));
    enc
}

fn package_op(opcode: &[u8], body: impl IntoIterator<Item = Term>) -> Term {
    let body = concat(body);
    concat([opcode.to_vec(), pkg_length(body.len()), body])
}

/// A four-character `NameSeg`, padded with `_` as ASL does.
pub(crate) fn name_seg(name: &str) -> [u8; 4] {
    assert!(
        !name.is_empty() && name.len() <= 4,
        "invalid NameSeg {name:?}"
    );
    let mut seg = *b"____";
    seg[..name.len()].copy_from_slice(name.as_bytes());
    seg
}

/// An ASL `NamePath` such as `\_SB.PCI0`, `^ISA` or `_UID`.
pub(crate) fn path(name: &str) -> Term {
    let rest = name.trim_start_matches(['\\', '^']);
    let mut out = name.as_bytes()[..name.len() - rest.len()].to_vec();
    let segs: Vec<[u8; 4]> = if rest.is_empty() {
        vec![]
    } else {
        rest.split('.').map(name_seg).collect()
    };
    match segs.len() {
        0 => out.push(0),
        1 => {}
        2 => out.push(0x2e),
        n => out.extend([0x2f, n as u8]),
    }
    out.extend(segs.into_iter().flatten());
    out
}

pub(crate) fn zero() -> Term {
    vec![0x00]
}
pub(crate) fn one() -> Term {
    vec![0x01]
}
pub(crate) fn ones() -> Term {
    vec![0xff]
}
pub(crate) fn byte(v: u8) -> Term {
    vec![0x0a, v]
}
pub(crate) fn word(v: u16) -> Term {
    concat([vec![0x0b], v.to_le_bytes().to_vec()])
}
pub(crate) fn dword(v: u32) -> Term {
    concat([vec![0x0c], v.to_le_bytes().to_vec()])
}
pub(crate) fn qword(v: u64) -> Term {
    concat([vec![0x0e], v.to_le_bytes().to_vec()])
}

/// The shortest integer encoding, as `iasl` emits it.
pub(crate) fn int(v: u64) -> Term {
    match v {
        0 => zero(),
        1 => one(),
        2..=0xff => byte(v as u8),
        0x100..=0xffff => word(v as u16),
        0x1_0000..=0xffff_ffff => dword(v as u32),
        _ => qword(v),
    }
}

pub(crate) fn string(s: &str) -> Term {
    concat([vec![0x0d], s.as_bytes().to_vec(), vec![0]])
}

/// `EisaId ("PNP0A03")`
pub(crate) fn eisa_id(id: &str) -> Term {
    let b = id.as_bytes();
    assert!(b.len() == 7, "invalid EISA id {id:?}");
    let product = u32::from_str_radix(&id[3..], 16).expect("EISA product id is hex");
    let v = (u32::from(b[0] - 0x40) << 26)
        | (u32::from(b[1] - 0x40) << 21)
        | (u32::from(b[2] - 0x40) << 16)
        | product;
    dword(v.swap_bytes())
}

pub(crate) fn arg(i: u8) -> Term {
    vec![0x68 + i]
}
pub(crate) fn local(i: u8) -> Term {
    vec![0x60 + i]
}

pub(crate) fn name(n: &str, value: Term) -> Term {
    concat([vec![0x08], path(n), value])
}
pub(crate) fn scope(n: &str, body: impl IntoIterator<Item = Term>) -> Term {
    package_op(&[0x10], std::iter::once(path(n)).chain(body))
}
pub(crate) fn device(n: &str, body: impl IntoIterator<Item = Term>) -> Term {
    package_op(&[0x5b, 0x82], std::iter::once(path(n)).chain(body))
}
fn method_with_flags(n: &str, flags: u8, body: impl IntoIterator<Item = Term>) -> Term {
    package_op(&[0x14], [path(n), vec![flags]].into_iter().chain(body))
}
pub(crate) fn method(n: &str, args: u8, body: impl IntoIterator<Item = Term>) -> Term {
    method_with_flags(n, args, body)
}
pub(crate) fn serialized_method(n: &str, args: u8, body: impl IntoIterator<Item = Term>) -> Term {
    method_with_flags(n, args | 0x08, body)
}
pub(crate) fn if_(predicate: Term, body: impl IntoIterator<Item = Term>) -> Term {
    package_op(&[0xa0], std::iter::once(predicate).chain(body))
}
pub(crate) fn else_(body: impl IntoIterator<Item = Term>) -> Term {
    package_op(&[0xa1], body)
}
pub(crate) fn while_(predicate: Term, body: impl IntoIterator<Item = Term>) -> Term {
    package_op(&[0xa2], std::iter::once(predicate).chain(body))
}
/// `Package (count) { elements }` where `count` may exceed the initializers.
pub(crate) fn package_n(count: u8, elements: impl IntoIterator<Item = Term>) -> Term {
    package_op(&[0x12], std::iter::once(vec![count]).chain(elements))
}
pub(crate) fn package(elements: Vec<Term>) -> Term {
    let count = u8::try_from(elements.len()).expect("package has at most 255 elements");
    package_n(count, elements)
}
/// `Buffer (size) { data }` where `size` may exceed the initializer.
pub(crate) fn buffer_n(size: Term, data: &[u8]) -> Term {
    package_op(&[0x11], [size, data.to_vec()])
}
pub(crate) fn buffer(data: &[u8]) -> Term {
    buffer_n(int(data.len() as u64), data)
}

/// `Method` invocation; the argument count is implied by the callee.
pub(crate) fn call(n: &str, args: impl IntoIterator<Item = Term>) -> Term {
    concat(std::iter::once(path(n)).chain(args))
}

/// `External (name, type, args)` with the ACPI `ObjectType` codes.
pub(crate) fn external(n: &str, object_type: u8, args: u8) -> Term {
    concat([vec![0x15], path(n), vec![object_type, args]])
}
pub(crate) const PACKAGE_OBJ: u8 = 4;
pub(crate) const DEVICE_OBJ: u8 = 6;
pub(crate) const METHOD_OBJ: u8 = 8;

pub(crate) const SYSTEM_IO: u8 = 1;
pub(crate) const PCI_CONFIG: u8 = 2;

pub(crate) fn op_region(n: &str, space: u8, offset: Term, length: Term) -> Term {
    concat([vec![0x5b, 0x80], path(n), vec![space], offset, length])
}

pub(crate) enum FieldUnit<'a> {
    Named(&'a str, usize),
    Reserved(usize),
}

/// `Field (region, flags) { units }`; `flags` packs access type, lock and update rules.
pub(crate) fn field(region: &str, flags: u8, units: &[FieldUnit]) -> Term {
    let units = units.iter().map(|unit| match unit {
        FieldUnit::Named(n, bits) => concat([name_seg(n).to_vec(), field_length(*bits)]),
        FieldUnit::Reserved(bits) => concat([vec![0], field_length(*bits)]),
    });
    package_op(
        &[0x5b, 0x81],
        [path(region), vec![flags]].into_iter().chain(units),
    )
}

pub(crate) fn mutex(n: &str, sync_level: u8) -> Term {
    concat([vec![0x5b, 0x01], path(n), vec![sync_level]])
}
pub(crate) fn acquire(mutex: Term, timeout: u16) -> Term {
    concat([vec![0x5b, 0x23], mutex, timeout.to_le_bytes().to_vec()])
}

macro_rules! fixed_ops {
    ($($(#[$doc:meta])* $name:ident($($arg:ident),*) = [$($op:expr),+];)*) => {$(
        $(#[$doc])*
        pub(crate) fn $name($($arg: Term),*) -> Term {
            concat([vec![$($op),+] $(, $arg)*])
        }
    )*};
}

fixed_ops! {
    ret(value) = [0xa4];
    store(source, target) = [0x70];
    notify(object, value) = [0x86];
    add(a, b, target) = [0x72];
    subtract(a, b, target) = [0x74];
    increment(target) = [0x75];
    shift_left(a, b, target) = [0x79];
    shift_right(a, b, target) = [0x7a];
    and(a, b, target) = [0x7b];
    or(a, b, target) = [0x7d];
    deref_of(object) = [0x83];
    concatenate_res_template(a, b, target) = [0x84];
    size_of(object) = [0x87];
    index(object, idx, target) = [0x88];
    land(a, b) = [0x90];
    lor(a, b) = [0x91];
    lnot(a) = [0x92];
    lequal(a, b) = [0x93];
    lless(a, b) = [0x95];
    to_buffer(source, target) = [0x96];
    to_hex_string(source, target) = [0x98];
    release(mutex) = [0x5b, 0x27];
    sleep(ms) = [0x5b, 0x22];
}

fn create_field(opcode: u8, buf: Term, idx: Term, n: &str) -> Term {
    concat([vec![opcode], buf, idx, path(n)])
}
pub(crate) fn create_dword_field(buf: Term, idx: Term, n: &str) -> Term {
    create_field(0x8a, buf, idx, n)
}
pub(crate) fn create_word_field(buf: Term, idx: Term, n: &str) -> Term {
    create_field(0x8b, buf, idx, n)
}
pub(crate) fn create_byte_field(buf: Term, idx: Term, n: &str) -> Term {
    create_field(0x8c, buf, idx, n)
}
pub(crate) fn create_qword_field(buf: Term, idx: Term, n: &str) -> Term {
    create_field(0x8f, buf, idx, n)
}

/// `ToUUID ("...")` as the 16-byte little-endian GUID buffer.
pub(crate) fn uuid(u: u128) -> Term {
    let b = u.to_be_bytes();
    let mut le = [0u8; 16];
    le[..4].copy_from_slice(&[b[3], b[2], b[1], b[0]]);
    le[4..6].copy_from_slice(&[b[5], b[4]]);
    le[6..8].copy_from_slice(&[b[7], b[6]]);
    le[8..].copy_from_slice(&b[8..]);
    buffer(&le)
}

/// Resource descriptors (ACPI 6.5 §6.4), concatenated by [`resource_template`].
pub(crate) mod res {
    use super::{buffer, concat, Term};

    /// `IO (Decode16, min, max, alignment, length)`
    pub(crate) fn io(min: u16, max: u16, alignment: u8, length: u8) -> Term {
        concat([
            vec![0x47, 0x01],
            min.to_le_bytes().to_vec(),
            max.to_le_bytes().to_vec(),
            vec![alignment, length],
        ])
    }
    /// `IRQNoFlags () { irqs }`
    pub(crate) fn irq_no_flags(irqs: &[u8]) -> Term {
        let mask: u16 = irqs.iter().map(|i| 1u16 << i).sum();
        concat([vec![0x22], mask.to_le_bytes().to_vec()])
    }
    /// `Interrupt (ResourceConsumer, Level, ActiveHigh, Shared) { irqs }`
    pub(crate) fn interrupt_level_shared(irqs: &[u32]) -> Term {
        let mut body = vec![0x09, irqs.len() as u8];
        body.extend(irqs.iter().flat_map(|i| i.to_le_bytes()));
        large(0x89, body)
    }
    fn large(tag: u8, body: Term) -> Term {
        concat([vec![tag], (body.len() as u16).to_le_bytes().to_vec(), body])
    }

    pub(crate) const MEMORY_RANGE: u8 = 0;
    pub(crate) const IO_RANGE: u8 = 1;
    pub(crate) const BUS_NUMBER_RANGE: u8 = 2;
    /// General flags: producer, positive decode, fixed minimum and maximum.
    const PRODUCER_FIXED: u8 = 0x0c;

    /// Word, DWord and QWord address space descriptors with fixed min/max.
    /// `type_flags` holds the cacheability/read-write or I/O range bits.
    pub(crate) fn word_address(
        kind: u8,
        type_flags: u8,
        [gran, min, max, tra, len]: [u16; 5],
    ) -> Term {
        let mut body = vec![kind, PRODUCER_FIXED, type_flags];
        body.extend(
            [gran, min, max, tra, len]
                .iter()
                .flat_map(|v| v.to_le_bytes()),
        );
        large(0x88, body)
    }
    pub(crate) fn dword_address(
        kind: u8,
        type_flags: u8,
        [gran, min, max, tra, len]: [u32; 5],
    ) -> Term {
        let mut body = vec![kind, PRODUCER_FIXED, type_flags];
        body.extend(
            [gran, min, max, tra, len]
                .iter()
                .flat_map(|v| v.to_le_bytes()),
        );
        large(0x87, body)
    }
    pub(crate) fn qword_address(
        kind: u8,
        type_flags: u8,
        [gran, min, max, tra, len]: [u64; 5],
    ) -> Term {
        let mut body = vec![kind, PRODUCER_FIXED, type_flags];
        body.extend(
            [gran, min, max, tra, len]
                .iter()
                .flat_map(|v| v.to_le_bytes()),
        );
        large(0x8a, body)
    }

    /// `ResourceTemplate () { descriptors }`, closed by an end tag with a zero checksum.
    pub(crate) fn resource_template(descriptors: impl IntoIterator<Item = Term>) -> Term {
        buffer(&concat(descriptors.into_iter().chain([vec![0x79, 0x00]])))
    }
}
