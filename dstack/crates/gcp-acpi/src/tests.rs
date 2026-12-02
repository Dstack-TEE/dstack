// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

use sha2::{Digest, Sha384};

use crate::{build, MachineConfig};

/// A c3-standard shape: 4 GiB per vCPU, at most 44 vCPUs per NUMA node.
fn c3_standard(cpu_count: u16, numa_nodes: u16) -> MachineConfig {
    MachineConfig {
        cpu_count,
        memory_size: u64::from(cpu_count) << 32,
        numa_nodes,
        gpu: false,
    }
}

const A3_HIGHGPU_1G: MachineConfig = MachineConfig {
    cpu_count: 26,
    memory_size: 234 << 30,
    numa_nodes: 1,
    gpu: true,
};

/// `ACPI DATA` digests from RTMR0 event logs of GCE TDX VMs, captured
/// 2026-12-02, in measurement order: table-loader, rsdp, tables. Disks, local
/// SSDs and the zone were varied without changing them.
fn captured() -> [(&'static str, MachineConfig, [&'static str; 3]); 7] {
    [
        (
            "c3-standard-4",
            c3_standard(4, 1),
            [
                "ee0cc4f8fa34d548c7bad109ad5da7a7469c6a84967b919120b63bdfd9a50def29f37e0b7f0d40110304c70f1615998f",
                "957129f88ef987bf483b2fd0b8b7fab43b5477e394a683f74fbf662217e8fa2279c2fed9b877ccea0c9b9be916b55cca",
                "70cb7693cd1bee8a9870f8ab7b049e06960196c7f3c1a486b771d8205446ede22d45b7bcc3bbc0e9ec44b5eb7df3b84d",
            ],
        ),
        (
            "c3-standard-8",
            c3_standard(8, 1),
            [
                "e828c43ec73e8bf887cd888d218257b453918c2dea7fba9c76344346d55c94f70a927ed0b342ba39bb88bdfae7226117",
                "4b7f3aadcf86c3b58eb55c5a30026cdfc89db04af2b33e3e3e063c117d08b7af34cac43038da500718d89d09d81ee418",
                "b3eaba03d9fc5a068e3bd3a88a4840642d65a10df4017eb6dff01e3ee469e7acd587839cc94b29a180bca1a13e6b9cfd",
            ],
        ),
        (
            "c3-standard-22",
            c3_standard(22, 1),
            [
                "e9546f446612a4e1597caa283f52b5204c7739a1157f3b51bda90b4b9af3f56d443ab5ff9929079cfb523a91e3ee305e",
                "23307a6e9314329d1a87c5eed0e4456e9c3d3912efe1ef0af6b8db62aeeff1cfda182a5245bedc3e74098eb103a6ef9f",
                "fb3f7aef27e8bf958cdadf394dd6fa5f4b35a3760325052483d7bcf81eeb7be2796d017b9300c0de8104c71530181b3c",
            ],
        ),
        (
            "c3-standard-44",
            c3_standard(44, 1),
            [
                "700fcf25c0a5719655e82a0122ea13dc440be8dbc326a6ceabc2c50af3ff26f666ec923e1595c0efa1c529fcb42304a7",
                "82cdb41605a0514294b961a606f45649b514a66bbb15558e405e274f3ea4e2bae089d601b50bc29785e37d026a770d6d",
                "4170f5e3d6d4b5e9ec2d171a52f08f47136839807e5466ef5527b86a91530b49515dedc9e5d5bf132b1c9477c653f634",
            ],
        ),
        (
            "c3-standard-88",
            c3_standard(88, 2),
            [
                "6f0e6afb42ef596e115cd26cec263aacdbe1053c81a7b50aa6f0c6e1fa84e13b5bd92abb79c94a88db12ceb90b5e6a2a",
                "abe9471a1fdb8c47e3aa113b9d6dc796a6622bf7a845081f55b4d3c3e8840aa870d1d1ebaf8926d6f2497930142f796a",
                "42d328afbe9a44b87bb3093c6effcc3b3b30ef326fcf1ded027d04a3895517fe82ec9314d6fb831726c2b119e9258d7e",
            ],
        ),
        (
            "c3-standard-176",
            c3_standard(176, 4),
            [
                "f8b3e3e2b43e3a1dec676f8e7796bb8b41d1859cc7a09da527730205838b5d40f10ed41bf71fa4120e1240fd5a341a67",
                "92a6a07e0a02159e8500507ab9776e67b3c06ee38413ae18d1b30ac63c60fd4a8ab73acc8dedeb0ade6bf07a132fc05b",
                "25ef23269edbcd233a7495f0e712cd0e6d4c678c046fee87bab7faff6dc5e711141cc01ba590a16e9320df68f9a7765f",
            ],
        ),
        (
            "a3-highgpu-1g",
            A3_HIGHGPU_1G,
            [
                "bc851aa5b6e82ceca70f74c7405eca6f4bbccffa58637f52b06a22919574d6e336ab6c193798b926c1d942659176eaa4",
                "088f7b46561423db400530582ed615f6c56f3686c8429f4cfef852925973edebe8b1fb9108bb6e808b4d9691388c381a",
                "5b82d54c5794f5021247db1aabcf8aacd4de446348d6593b7f854a385843600a9216bcf9c23106af847aa839ea46ddfd",
            ],
        ),
    ]
}

#[test]
fn matches_gce_measurements() {
    for (shape, config, expected) in captured() {
        let blobs = build(&config).unwrap();
        let actual =
            [&blobs.loader, &blobs.rsdp, &blobs.tables].map(|b| hex::encode(Sha384::digest(b)));
        assert_eq!(actual, expected, "{shape}");
    }
}
