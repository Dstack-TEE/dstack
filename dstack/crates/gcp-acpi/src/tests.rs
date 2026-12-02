// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

use sha2::{Digest, Sha384};

use crate::{build, MachineConfig};

/// `ACPI DATA` digests from RTMR0 event logs of c3-standard TDX VMs
/// (GCE TDVF with MRTD f21e6b48..., captured 2026-12-02), in measurement
/// order: table-loader, rsdp, tables. Disks, local SSDs and the zone were
/// varied without changing them.
const CAPTURED: [(u16, [&str; 3]); 3] = [
    (
        4,
        [
            "ee0cc4f8fa34d548c7bad109ad5da7a7469c6a84967b919120b63bdfd9a50def29f37e0b7f0d40110304c70f1615998f",
            "957129f88ef987bf483b2fd0b8b7fab43b5477e394a683f74fbf662217e8fa2279c2fed9b877ccea0c9b9be916b55cca",
            "70cb7693cd1bee8a9870f8ab7b049e06960196c7f3c1a486b771d8205446ede22d45b7bcc3bbc0e9ec44b5eb7df3b84d",
        ],
    ),
    (
        8,
        [
            "e828c43ec73e8bf887cd888d218257b453918c2dea7fba9c76344346d55c94f70a927ed0b342ba39bb88bdfae7226117",
            "4b7f3aadcf86c3b58eb55c5a30026cdfc89db04af2b33e3e3e063c117d08b7af34cac43038da500718d89d09d81ee418",
            "b3eaba03d9fc5a068e3bd3a88a4840642d65a10df4017eb6dff01e3ee469e7acd587839cc94b29a180bca1a13e6b9cfd",
        ],
    ),
    (
        22,
        [
            "e9546f446612a4e1597caa283f52b5204c7739a1157f3b51bda90b4b9af3f56d443ab5ff9929079cfb523a91e3ee305e",
            "23307a6e9314329d1a87c5eed0e4456e9c3d3912efe1ef0af6b8db62aeeff1cfda182a5245bedc3e74098eb103a6ef9f",
            "fb3f7aef27e8bf958cdadf394dd6fa5f4b35a3760325052483d7bcf81eeb7be2796d017b9300c0de8104c71530181b3c",
        ],
    ),
];

#[test]
fn c3_standard_matches_gce_measurements() {
    for (cpus, expected) in CAPTURED {
        let blobs = build(&MachineConfig::c3_standard(cpus)).unwrap();
        let actual =
            [&blobs.loader, &blobs.rsdp, &blobs.tables].map(|b| hex::encode(Sha384::digest(b)));
        assert_eq!(actual, expected, "c3-standard-{cpus}");
    }
}
