# TDX Hardware Key Provider

The `tdx-seal` key provider derives a CVM's app keys and disk key from the TDX
module's hardware sealing key (`TDG.MR.KEY.GET`). No KMS, SGX enclave, or other
service is involved. The same CVM on the same host gets the same keys after every
restart, as long as the host's TDX module is not updated (see
[TDX module updates](#tdx-module-updates)). Use it for CVMs that must recover
their encrypted state on their own, such as a KMS CVM. Application CVMs normally
keep using `key_provider: kms`.

## Requirements

- A TDX module that reports `TDX_FEATURES0.HW_SEALING` (bit 12). The CPU
  microcode matters too: module 2.0.18 reports it on a Xeon 6776P with microcode
  `0x1000444`, but not on a Xeon 6767P with microcode `0x10003c2`. A guest on a
  platform without sealing stops at boot with `the TDX module or CPU does not
  support hardware sealing`.
- A dstack OS image that ships this provider, and a VMM that recognizes it.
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
| CPUSVN and TEE_TCB_SVN | Fixed at first boot, see [Recovery](#recovery) |

The guest refuses to derive the key in a debug, profiled, or migratable TD.
Containers given
`/dev/tdx_guest` can call `TDG.MR.KEY.GET` too, but RTMR3 has moved past
`boot-mr-done` by then, so they cannot derive the provider's key again.

TDX module 2.0.18 accepts the MRCONFIGID and MROWNERCONFIG policy bits but
ignores them during derivation, so the provider does not select them. RTMR3
binds the app identity instead.

## Recovery

When it formats a new disk, the guest seals it to the running CPUSVN and
TEE_TCB_SVN, and stores them in `.instance_info` (`tdx_sealing`) through the
host API. Later boots derive the key for the stored SVNs, so a microcode update
that raises CPUSVN keeps the key. The stored values are host-supplied, but they
only select a key: values that differ from the first boot derive a key that does
not unlock the disk. Keep `.instance_info`, the encrypted disk, and the launch
configuration together. If the parameters are missing for an existing disk, or
their version is unknown, startup stops.

This pinning is a trade-off. The TCB the disk was first sealed to can derive the
key for the disk's lifetime, even after a later update fixes a vulnerability in
it. Like any local sealing, it gives no rollback protection either: the host can
restore an older copy of the disk together with its `.instance_info`.

When a measured input in the table changes, the CVM derives a different key and
the disk does not unlock. The data stays intact: restoring the original
configuration on the same host restores the key. Hardware replacement, OS
upgrades, compose changes, and VM resizing therefore need a migration path
outside this provider, such as the KMS onboarding and replication flow.

## TDX module updates

Treat every TDX module update on a host that runs `tdx-seal` CVMs as a key-loss
event, and migrate state such as KMS roots off those CVMs first. Intel only
specifies that sealing keys are bound to the platform; it does not promise that
they survive a module update, and the stored SVNs cannot recover a key the new
module derives differently. Two known cases:

- Module 2.0.20 (and 1.5.36) mixes the key policy into the derivation, while
  2.0.18 (and 1.5.34) does not. The SVNs stay the same, but every key changes.
- Module 2.0.18 refuses a request for a lower module major SVN
  (`TEE_TCB_SVN[1]`), although it accepts a lower CPUSVN and a lower minor SVN
  (`TEE_TCB_SVN[0]`). An update that raises the major SVN loses the key.
