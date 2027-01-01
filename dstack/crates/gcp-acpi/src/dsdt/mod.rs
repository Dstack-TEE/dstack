// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

//! GCE's DSDT. It depends only on whether a GPU is attached: processors live
//! in the SSDT, and the PCI windows are patched in by the firmware after the
//! table has been measured.

use crate::aml::*;

mod acad;
mod chipset;
mod cpus;
mod dbg;
mod gpe;
mod isa;
mod links;
mod memhp;
mod pci0;
mod pcihp;

/// DSDT integers the firmware rewrites with the PCI windows it assigned, in
/// the order GCE's vendor loader commands list them.
pub(crate) const PCI_WINDOW_NAMES: [&str; 30] = [
    "PB0S", "PB0E", "PB1V", "PB1S", "PB1E", "PB1L", "PBIS", "PBIE", "PWS0", "PWE0", "PWS1", "PWE1",
    "PWS2", "PWE2", "PWS3", "PWE3", "PWS4", "PWE4", "PWS5", "PWE5", "PWS6", "PWE6", "PWS7", "PWE7",
    "PWS8", "PWE8", "PWS9", "PWE9", "PWSA", "PWEA",
];

pub(crate) use pci0::names as host_bridges;

/// DSDT body: everything after the 36-byte table header.
pub(crate) fn body(gpu: bool) -> Vec<u8> {
    let externals = if_(
        zero(),
        [
            external("\\_SB.CPON", PACKAGE_OBJ, 0),
            external("\\_SB.MNOT", METHOD_OBJ, 2),
            external("\\_SB.NTFY", METHOD_OBJ, 2),
            external("\\_SB.PCI0.PCNT", METHOD_OBJ, 2),
        ],
    );
    std::iter::once(externals)
        .chain(dbg::build())
        .chain(pci0::build(gpu))
        .chain(chipset::build())
        .chain(isa::build())
        .chain(pcihp::build())
        .chain(links::build())
        .chain(cpus::build())
        .chain(acad::build(!gpu))
        .chain(memhp::build())
        .chain(gpe::build())
        .chain(gpu.then(pci0::extra_root).into_iter().flatten())
        .flatten()
        .collect()
}
