// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

//! `etc/table-loader`: QEMU's 128-byte loader commands plus GCE's vendor
//! command that tells the firmware where to write the PCI windows.

use crate::TABLES_FILE;

const COMMAND_SIZE: usize = 128;
const FILE_NAME_SIZE: usize = 56;
/// Offsets one vendor command can carry.
const PATCH_OFFSETS_PER_COMMAND: usize = 16;
const PCI_WINDOW_PATCH: u32 = 0x8000_0003;

#[derive(Default)]
pub(crate) struct Loader(Vec<u8>);

fn file_name(name: &str) -> Vec<u8> {
    let mut out = name.as_bytes().to_vec();
    out.resize(FILE_NAME_SIZE, 0);
    out
}

impl Loader {
    fn push(&mut self, kind: u32, fields: Vec<u8>) {
        let start = self.0.len();
        self.0.extend(kind.to_le_bytes());
        self.0.extend(fields);
        assert!(
            self.0.len() - start <= COMMAND_SIZE,
            "loader command too long"
        );
        self.0.resize(start + COMMAND_SIZE, 0);
    }

    pub(crate) fn allocate(&mut self, file: &str, alignment: u32, zone: u8) {
        let mut f = file_name(file);
        f.extend(alignment.to_le_bytes());
        f.push(zone);
        self.push(1, f);
    }

    pub(crate) fn add_pointer(&mut self, dest: &str, src: &str, offset: u32, size: u8) {
        let mut f = file_name(dest);
        f.extend(file_name(src));
        f.extend(offset.to_le_bytes());
        f.push(size);
        self.push(2, f);
    }

    pub(crate) fn add_checksum(&mut self, file: &str, offset: u32, start: u32, length: u32) {
        let mut f = file_name(file);
        for v in [offset, start, length] {
            f.extend(v.to_le_bytes());
        }
        self.push(3, f);
    }

    /// GCE vendor commands: offsets of the DSDT integers the firmware
    /// overwrites with the PCI windows of host bridge `bridge`, 16 per
    /// command, numbered consecutively and followed by the bridge index.
    pub(crate) fn patch_pci_windows(&mut self, offsets: &[u32], bridge: u32) {
        for (i, chunk) in offsets.chunks(PATCH_OFFSETS_PER_COMMAND).enumerate() {
            let mut f = file_name(TABLES_FILE);
            f.extend(chunk.iter().flat_map(|o| o.to_le_bytes()));
            f.extend(bridge.to_le_bytes());
            self.push(PCI_WINDOW_PATCH + i as u32, f);
        }
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.0
    }
}

/// Zones of the `ALLOCATE` command.
pub(crate) const ZONE_HIGH: u8 = 1;
pub(crate) const ZONE_FSEG: u8 = 2;
