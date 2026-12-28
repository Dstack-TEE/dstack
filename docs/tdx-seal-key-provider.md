# TDX Hardware Key Provider

The `tdx-seal` key provider derives a CVM's app keys and disk key from the TDX
module's hardware sealing key (`TDG.MR.KEY.GET`). No KMS, SGX enclave, or other
service is involved. The same CVM on the same host gets the same keys after every
restart, as long as the host's TCB (CPU microcode and TDX module) is not
updated (see [TCB updates](#tcb-updates)). Use it for CVMs that must recover
their encrypted state on their own, such as a KMS CVM. Application CVMs normally
keep using `key_provider: kms`.

## Requirements

- A TDX module that reports `TDX_FEATURES0.HW_SEALING` (bit 12). The CPU
  microcode matters too: module 2.0.18 reports it on a Xeon 6776P with microcode
  `0x1000444`, but not on a Xeon 6767P with microcode `0x10003c2`. A guest on a
  platform without sealing stops at boot with `the TDX module or CPU does not
  support hardware sealing`.
- A dstack OS image that ships this provider, and a VMM that recognizes it. With
  a VMM newer than 0.6.8, the guest OS must be newer than 0.6.8 too.
- Encrypted storage, which is the default.

No host configuration is needed. The guest kernel sets
`TDCS.TD_CTLS.ENABLE_HW_KEYS` itself, so neither KVM nor QEMU has to set the
`TD_PARAMS.CONFIG_FLAGS.SEALING` flag.

## Enable the provider

Set this field in the app-compose document:

```json
{"key_provider": "tdx-seal"}
```

`dstack deploy --key-provider tdx-seal` and `vmm-cli.py compose --key-provider
tdx-seal` set the same field. The VMM rejects the provider on non-TDX hosts and
for simulated or `no_tee` CVMs.

## What the key is bound to

| Input | Changes when |
| --- | --- |
| Platform hardware secret | The CVM moves to another host |
| MRTD | The OVMF firmware changes |
| RTMR0 | vCPU count, memory size, attached devices, or ACPI tables change |
| RTMR1 | The kernel changes, or the memory size changes |
| RTMR2 | The kernel command line or initramfs changes |
| RTMR3 at `boot-mr-done` | The app id, compose hash, init scripts, GPU policy, or instance id changes |
| MROWNER | The host sets a different MROWNER |
| ATTRIBUTES and XFAM | TD attributes (for example DEBUG) or XSAVE features change |
| CPUSVN and TEE_TCB_SVN | A microcode or TDX module update changes the running TCB |

The guest refuses to derive the key in a debug, profiled, or migratable TD.
Containers given
`/dev/tdx_guest` can call `TDG.MR.KEY.GET` too, but RTMR3 has moved past
`boot-mr-done` by then, so they cannot derive the provider's key again.

TDX module 2.0.18 accepts the MRCONFIGID and MROWNERCONFIG policy bits but
ignores them during derivation, so the provider does not select them. RTMR3
binds the app identity instead.

## Recovery

The guest always derives the key for the running CPUSVN and TEE_TCB_SVN, read
from its own TDREPORT. It stores no SVNs and takes none from the host, so the
host cannot make a new disk be sealed to an older, vulnerable TCB. A disk
created after a TCB update cannot be unlocked by the older TCB, but a disk
created before it stays bound to that older TCB. Like any local sealing, it
gives no rollback protection: the host can restore an older copy of the disk.

Keep `.instance_info`, the encrypted disk, and the launch configuration
together. `.instance_info` holds the app id and the seed of the instance id,
which RTMR3 covers, so the disk may not unlock without it. The VMM generates and
stores the seed before the first launch.

VMM 0.6.8 or earlier can leave the seed to the guest. The guest then reports the
one it generated, and stops before formatting the disk unless the VMM
acknowledges the report. A newer VMM acknowledges it without storing the seed,
so let a CVM finish its first boot before upgrading the VMM.

When a measured input in the table changes, the CVM derives a different key and
the disk does not unlock. The data stays intact: restoring the original
configuration on the same host restores the key. Hardware replacement, OS
upgrades, compose changes, and VM resizing therefore need a migration path
outside this provider, such as the KMS onboarding and replication flow.

CVMs on guest OS 0.6.8 or earlier depend on SVNs stored in `.instance_info`,
which newer VMMs do not keep. With a newer VMM, a new one stops before
formatting its disk, and an existing one loses its SVNs at the next launch and
stops at boot. Rolling the VMM back does not restore them. Before upgrading the
VMM, move their state to a new CVM on a newer guest OS through the same flow.

## TCB updates

Treat every microcode or TDX module update on a host that runs `tdx-seal` CVMs
as a key-loss event, and migrate state such as KMS roots off those CVMs first.
An update that raises CPUSVN or TEE_TCB_SVN changes the key. A module update can
change it even when the SVNs stay the same: module 2.0.20 (and 1.5.36) mixes the
key policy into the derivation, while 2.0.18 (and 1.5.34) does not.
