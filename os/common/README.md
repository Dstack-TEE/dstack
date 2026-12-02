# Common guest-OS inputs

Files here are inputs to the guest image that do not depend on how the image is
built. Backends reference them in place rather than copying them.

| Path | Contents |
|------|----------|
| `rootfs/` | dstack services, configuration and helpers installed into every guest; `tee-simulator/` is dev-flavor only |
| `initramfs/init` | the initramfs init script |
| `kernel/patches/` | guest kernel patches |
| `ovmf/patches/` | OVMF (EDK2) patches |
| `zfs/patches/` | OpenZFS patches |
| `sysbox/` | Sysbox patches, generated protobuf sources, units and configuration |
| `containerd/` | containerd and stargz-snapshotter configuration |
| `nvidia/` | NVIDIA topology probe, module-option generator, autoload blacklist and units |
| `nvidia-container-toolkit/` | NVIDIA Container Toolkit configuration |
| `nvattest/` | nvattest pinned `Cargo.lock` and its `dstack-prepare` ordering drop-in |
| `scripts/` | kernel-config checks and the AWS EC2 image hardening audit |

The mkosi backend installs these from its components under
`../mkosi/components/`; `grep -rn os/common ../mkosi` lists every use. A change
to any of these files changes the guest image.
