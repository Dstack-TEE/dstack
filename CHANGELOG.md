# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.6.9] - 2026-12-27

### Upgrade notes

- **Migrate existing `sev-snp` and `tdx-seal` CVMs before upgrading the VMM.**
  Guest OS releases 0.6.4 to 0.6.8 need the sealing parameters stored in
  `.instance_info` to unlock their disk. The new VMM does not keep them, so
  these CVMs can fail to start after the VMM upgrade, and rolling the VMM back
  does not restore the parameters. Move their state, such as KMS roots, to a
  new CVM on the new guest OS first. Changing the OS image of an existing CVM
  in place changes its key and does not unlock the old disk.
- **The guest formats an encrypted data disk only if it is blank.** If the
  `dstack-data` partition has no valid LUKS header and its first 32 KiB are not
  all zeros, the boot now stops instead of formatting it. Restore the header
  from a backup, to the partition or, for a disk created by 0.5.x, to the whole
  disk. To give the data up, zero the first 32 KiB of the partition, not of the
  disk. Disks with `requirements.ephemeral_data_disk` are still formatted on
  every boot.
- **New CVMs need guest OS 0.5.6 or later.** The VMM refuses to create one on
  an older image, or to start one that has no instance ID seed yet. Existing
  CVMs on those images still start if they finished their first boot. Move a
  CVM that has never booted to a newer image.
- **Let CVMs finish their first boot before upgrading the VMM.** The new VMM
  generates the instance ID seed itself and no longer stores one reported by a
  guest. A CVM still in its first boot during the upgrade gets another seed on
  its next start and cannot unlock its disk.
- **A CVM does not start if its stored app ID differs from its manifest.**
- **Upgrade the VMM before or together with the local key provider.** A new
  guest and a new provider exchange the sealing key with X-Wing, which a VMM
  from 0.6.8 or earlier cannot relay. The new provider also has a new
  `MRENCLAVE`, which changes the sealing key of existing CVMs that use it, so
  migrate their state first.
- **The KMS, gateway and verifier images have new digests.** Register the new
  compose hashes of the CVMs that run them before upgrading.

### Security

- **`sev-snp` and `tdx-seal` always seal to the current TCB.** The guest
  derived its seed for TCB SVNs stored in host-controlled `.instance_info`, so
  a host could make a new disk look initialized and have it sealed to an older
  TCB. The guest now reads the SVNs from its own report on every boot and no
  longer stores them (GHSA-r4xv-86gh-2vwg). A microcode, TDX module or SNP
  firmware update that raises the TCB now changes the key; migrate state off
  these CVMs before such an update.
- **The guest checks the gateway app ID during the TLS handshake**, before it
  sends the `RegisterCvm` request. A host could redirect it to another app
  under the same KMS, which then received the request and its agent token
  (GHSA-568f-mpq9-27v7).
- **The local key provider delivers the sealing key with X-Wing**
  (X25519 + ML-KEM-768), so traffic recorded today does not reveal it to a
  future quantum computer. Older guests and providers still interoperate with
  the previous format.
- The guest kernel is 6.18.68, and the guest OS, KMS, gateway and verifier
  images carry current Debian security updates, including the `shadow` fix for
  CVE-2026-150246.

### Added

- **HGX H200 Protected PCIe boots under the default GPU policy.** The guest
  attests the 8 GPUs and 4 NVSwitches and accepts CC off only if the signed
  claims show PPCIe mode, locked NVSwitches and one complete fabric. The
  measured `gpu-attestation` event has `version: 4` and `cc_mode: "ppcie"`, and
  the boot evidence uses the new format
  `nvidia-nvattest-boottime-ppcie-json-v1`. CC launches are unchanged.
- `sev-snp-qvl` verifies reports offline with caller-supplied collateral
  (`QuoteVerifier::verify_with_collateral`) and builds for WebAssembly.
- `FLAVORS="dev-debug"` builds a development guest image with a KASAN and
  lockdep kernel; see `docs/building-guest-os.md`.

### Changed

- guest: with storage encryption on, `requirements.ephemeral_data_disk`
  encrypts the data disk with a random per-boot key instead of the app's disk
  key, and a boot that turns the option off initializes the disk again. A disk
  last formatted by 0.6.3 to 0.6.8 still opens with its old data; boot this
  release once with the option on before turning it off.
- Guest: a data disk key epoch migration
  (`requirements.unsafe_allow_disk_migration`) changes the validated in-memory
  copy of the LUKS header and writes it to the disk, instead of changing the
  header on the disk and reading it again.
- **`dstack-util` in the guest OS is statically linked**, so it also runs in
  containers with another libc. The parts that need NVML moved to a new
  `dstack-gpu` binary, and `dstack-util gpu-info` is now `dstack-gpu info`.
  A script run through `dstack-util exec-with-env` now needs a `#!` line.
- **The instance ID is stable with `key_provider: none`.** The VMM stores the
  seed on the first launch and the guest keeps it, instead of picking a new one
  on every boot.
- **The KMS sends far fewer requests to the auth API.** `GetMeta` is served from
  a snapshot refreshed every 8 minutes, and `GetAppEnvEncryptPubKey` is cached
  for 10 minutes.
- **The KMS and the gateway verify a client's RA-TLS quote only for RPCs that
  use it.** Other RPCs no longer reject a certificate with an invalid quote.
- The KMS answers 422 for an invalid quote, 403 for a policy denial, and 503
  when quote collateral or the auth API is unavailable. Background guest tasks
  back off on 422 and 403.
- Containers in the guest get a default `nofile` limit of 1048576 instead of
  2^30.

### Fixed

- GPU containers start in guests with 8 GiB of memory or less.
- SSH login works in development images; `docs/usage.md` shows how to authorize
  a key.

### Removed

- **The Yocto guest OS backend.** mkosi is the only one. A checkout that ran
  `make os-deps` keeps the old submodule directories as untracked files; remove
  them before building an image.

## [0.6.8] - 2026-12-10

### Upgrade notes

- **Gateway kTLS offloads TLS 1.3 only on Linux 6.14+.** The gateway now
  offers TLS 1.3 by default, and an offloaded TLS 1.3 connection has to follow
  the client's key updates, which takes a kernel that can replace kTLS keys.
  With `[core.proxy.ktls]` on an older kernel, TLS 1.3 connections are served
  by rustls and startup logs a warning; TLS 1.2 is still offloaded.
- **`dstackup` deploys KMS 0.6.6 or later.** `dstackup install` renders the
  0.6 listener layout in `kms.toml`, defaults to the digest-pinned
  `dstack-kms:0.6.7` image and rejects older `--kms-image` tags. After the KMS
  CVM bootstraps it verifies the KMS attestation and records
  `kmsContractAddr` and root epoch 0 in `auth-allowlist.json`. An existing
  pre-0.6.6 KMS VM is kept with its keys and needs its root epoch registered
  by hand; see
  [Upgrading the local KMS to root epochs](docs/onboarding.md#upgrading-the-local-kms-to-root-epochs). `--allow-unpinned-image` no longer has
  an effect with a KMS.

### Added

- **Gateway counts declined kTLS offloads.** A client that half-closes or
  resets before the handover is served in userspace and counted in the new
  `ktls_offload_declined` field of the `Status` RPC and
  `dstack_gateway_ktls_offload_declined_total`, not in `ktls_offload_failed`.
- **Gateway counts post-quantum TLS handshakes.** `/metrics` exports
  `dstack_gateway_tls_handshakes_total{kx="post_quantum"|"classical"}` for
  TLS handshakes the gateway terminates for apps, so operators can see how
  much ingress traffic still uses a classical-only key exchange.
- Guest OS releases publish a GitHub build provenance attestation for
  `os_image_hash`; see `docs/building-guest-os.md` to verify it.
- **Apps can restrict the OS images they boot on.** `DstackApp` keeps a
  per-app-epoch OS image list (`addOsImageHashAtEpoch(s)`,
  `removeOsImageHashAtEpoch(s)`, `allowedOsImagesAtEpoch`) that applies once
  the owner calls `setAllowAnyOsImage(false)`, so an app can refuse images the
  `DstackKms` allowlist still admits, such as development or vulnerable
  releases. `allowAnyOsImage` is on by default and after upgrading a proxy, so
  existing apps keep their decisions; the KMS allowlist applies either way.
  `dstack-auth` takes the same narrowing as an optional `apps.<appId>.osImages`.
- **GPUs report their PCIe Device Serial Number.** `GpuInfo` carries
  `pci_dsn`, and the guest `/metrics` exports
  `dstack_gpu_info{index, uuid, pci_bus_id, pci_dsn}`, so guest GPU telemetry
  can be joined with host-side telemetry of the same card.

### Changed

- **Guest-OS releases are tagged `os-v<version>`**, like the `kms-v` and
  `gateway-v` components, instead of `mkosi-os-v<version>`. The 0.6.0 through
  0.6.7 releases keep their `mkosi-os-v` tags. `dstackup` tries `os-v`, then
  `mkosi-os-v` and `guest-os-v`; `dstack-cloud`, `tools/dev-stack.sh` and the
  docs pick `mkosi-os-v` up to 0.6.7 and `os-v` after, instead of the
  `guest-os-v` tag they asked for, which was never published.
- **KMS and gateway RPC endpoints prefer post-quantum TLS key exchange.** They
  use the `aws-lc-rs` rustls provider, so `X25519MLKEM768` is negotiated with
  peers that support it and classical groups remain for older ones. The
  gateway's own outbound RA-TLS calls switch too. The gateway's app-facing TLS
  proxy is unchanged: the hybrid group needs TLS 1.3, which it gains with
  #1712. KMS installs the provider process-wide, so its Rocket TLS listeners
  now ignore `tls.ciphers` (no shipped config sets it).
- **Gateway offers TLS 1.3 on the TLS proxy.** The built-in default and the
  dstack-app entrypoint set `tls_versions = ["1.2", "1.3"]`, so clients that
  support it negotiate TLS 1.3 and, with the default `aws-lc-rs` provider,
  the hybrid `X25519MLKEM768` group. Configs that set `tls_versions` keep
  what they set. With `[core.proxy.ktls]`, an offloaded TLS 1.3 connection
  follows client key updates, answers one that requests an update, and
  refreshes its send key before AES-GCM's record limit, as rustls does.
- Packing a dm-verity volume shares extents with `FICLONERANGE` on
  copy-on-write filesystems such as XFS and Btrfs, instead of copying the
  filesystem image twice.

### Fixed

- **Gateway kTLS no longer reads a client alert as the end of the request.**
  On a spliced kTLS connection, any non-data record from the client was taken
  as an orderly end of its stream, so a fatal alert reached the app as a
  complete request. Only `close_notify` ends the stream now; other alerts fail
  the connection. A TLS 1.2 connection handed to the kernel is also closed
  before AES-GCM's record limit, as rustls closes it, instead of encrypting
  past it.
- **SEV-SNP hosts with firmware 1.58 or later.** Their version 5 attestation
  reports failed to parse, so guests did not boot and the KMS could not verify
  them. Report versions 3 to 5 are accepted now.
- **SEV-SNP guests can map large GPU BARs**, such as the 256 GiB BAR1 of an
  NVIDIA B200. The VMM gives them the host's physical address width, and the
  SEV-SNP OVMF is built with 1 GiB page tables, which changes `ovmf-sev.fd`
  and the SEV-SNP launch measurement. TDX firmware is unchanged.
- **Guest `Info` reports the real `device_id`** on TDX, GCP TDX, Nitro Enclave
  and AWS NitroTPM, the one dstack-verifier and the KMS derive, instead of
  `sha256("")`.
- On single-node hosts the VMM asks the host `kms_url` for the current SEV-SNP
  app epoch before the guest-only `cvm.kms_urls`, and `dstackup` sets it.
  `vmm-cli deploy` accepts `--env-file` with only `--kms-encrypt-url`.
- `dstackup` fixes: `WorkingDirectory=` in its units is accepted by systemd
  259, the VMM unit loads `vhost_vsock`, `image pull` ignores
  `*-kernel-devel.tar.gz`, and `dstack deploy` picks host ports inside the
  VMM port-mapping range.


### Removed

- **The Yocto guest-OS backend.** `os/yocto/`, its submodules, the
  `os-yocto`, `os-deps`, `os-image-yocto` and `os-repro-check-yocto` make
  targets and `./os/build.sh --backend yocto` are gone; build with
  `make os-image`. The patches and files the mkosi build used from the Yocto
  layers now live in `os/common/`, unchanged, so the OS image measurements do
  not change. A checkout that ran `make os-deps` keeps the submodule
  directories after pulling, and the mkosi build refuses to run with them as
  untracked files: delete `os/yocto/` and `.git/modules/os/yocto/`.

## [0.6.7] - 2026-12-01

### Upgrade notes

- **`secure_time` refuses a clock the host controls.** `secure_time` is on
  unless the app compose sets it to `false`, so this applies to every app
  that leaves it out. Such an app no longer boots on AWS, nor when the
  clocksource is not `tsc`. On AMD SEV-SNP the VMM launches it with Secure
  TSC, which needs QEMU >= 11.2 (not released yet), host kernel >= 6.18 and a
  CPU that supports it; an older QEMU exits at startup on the unknown
  `secure-tsc` property. Such a guest also needs a KMS and verifier of this
  release. Apps with `secure_time: false` launch as before.
- **RTMR3 of KMS apps changes.** Guests of this release add an `app-epoch`
  runtime event, so the runtime RTMR3 (PCR14 on TPM platforms) of every app with
  KMS keys differs from earlier images. Boot-time measurements are unchanged.
- **Certificates follow the measured app epoch.** `SignCert` signs under the
  app epoch the CVM's attestation records, so after an app epoch rotation a
  running CVM of this release keeps getting certificates from the old epoch,
  under that epoch's policy row, until it restarts; once that row is revoked,
  its certificate renewals are denied until then. Where nothing records it
  (older guests, Nitro Enclave) the current epoch is used as before.
- **SEV-SNP apps with KMS keys: upgrade the KMS, gateways and verifiers
  first.** SEV-SNP has no runtime register, so the VMM now binds the app epoch
  in MrConfigV3 at every launch, asking the KMS for the current one when no pin
  is set, and the guest refuses to boot without it. Older KMS, gateways and
  verifiers reject such a document, so upgrade them before the VMM and the
  guest images. The VMM binds the epoch only for images whose `metadata.json`
  sets `app_epoch_pin`, so older images launch as before. A new SEV-SNP image
  does not boot under an older VMM, and the VMM must reach the VM's KMS URLs at
  every cold start and automatic restart.
- **GPU apps: accept claims version `4.0`.** nvattest 2026.11.23 reports
  `x-nvidia-gpu-claims-version: "4.0"`, so app Rego that pins the claims
  version fails until it accepts it.

### Added

- **Landlock in the guest kernel.** `CONFIG_SECURITY_LANDLOCK` is now built in,
  so unprivileged sandboxes that rely on Landlock run inside CVMs. This
  changes the guest kernel and therefore the OS image measurements.
- **Secure TSC for AMD SEV-SNP guests.** The VMM launches an SNP guest with
  Secure TSC when `secure_time` is on, so the host cannot skew the guest
  clock.
- `vmm-cli compose --init-script` sets `init_script` in the app compose file.
- **The app key epoch is measured.** A guest with KMS keys records its app
  epoch in an `app-epoch` runtime event after `key-provider`, and certificates
  from the KMS `SignCert` carry it in the `PHALA_RATLS_APP_EPOCH` extension. A
  deployment can pin the app epoch with the MrConfigV3 field `app_epoch`
  (`vmm-cli deploy --app-epoch` or the VMM web UI), and `GetSealedEnvPubKey`
  takes an optional `app_epoch` to seal an env for such a VM. dstack-verifier
  reports the measured epoch as `app_epoch`. Older guests refuse a document
  with the field; on SEV-SNP, older KMS and verifiers do too. See
  [Measurement](docs/app-key-epochs.md#measurement).
- **`allowed_envs` entries can constrain values.** An entry may be `NAME: spec`,
  such as `PORT: int(1..=65535)` or `NETWORK: /mainnet|testnet/`, and the guest
  refuses to boot when a value does not match. `dstack-util validate-env`
  applies the same specs from an `init_script`, and `dstack-util import-env`
  takes variables from `.user-config` under them. `vmm-cli compose --env-spec`
  and the VMM web UI set them, and the VMM rejects malformed `int` and
  `float` specs at deployment. See
  [Environment value specs](docs/security/cvm-boundaries.md#environment-value-specs).
- **The KMS auth-eth server can require several RPC providers to agree.**
  `ETH_RPC_URLS` with `ETH_RPC_QUORUM=n/m` answers a read only with what n of
  the m endpoints return alike, and `ETH_MAX_BLOCK_AGE`, required with several
  endpoints, rejects a stale block.
  `dstack-app/deploy-to-vmm.sh` reads the endpoints from `rpc.json` and keeps
  API keys out of the measured compose file. See [Multiple RPC providers](dstack/kms/auth-eth/README.md#multiple-rpc-providers).
- **`key_provider: tdx-seal` derives keys from TDX hardware sealing.** The
  guest derives its seed with `TDG.MR.KEY.GET`, bound to the OS, VM
  configuration and app identity, so a CVM on a TDX host can recover its disk
  without a KMS or SGX. See [TDX Hardware Key Provider](docs/tdx-seal-key-provider.md).
- **The KMS auth-eth server can delegate app authorization.** With
  `APP_AUTH_URL` set, `/authorizeApp` and `GET /app/:appId` go to that service
  after `DstackKms` has checked the policy it owns (operation scope, root
  epoch, OS image), and the root epoch fields still come from the chain. A
  delegate failure is HTTP 503, not a denial. Upgrade `DstackKms` to an
  implementation with `checkKmsAppPolicy` before setting it. See
  [delegated app authorization](dstack/kms/auth-eth/README.md#delegated-app-authorization) (#1648).
- **`GetMeta` forwards the auth backend's info.** `auth_api_info` carries what
  the auth API reports as `authApiInfo`, unchanged; auth-eth reports its
  contract, chain, RPC URL without credentials, block tag, finality
  confirmations and policy block, so clients can tell when a policy change
  takes effect. `kms_contract_address`, `chain_id` and
  `app_auth_implementation` are deprecated in its favor (#1639).
- **The guest image ships the NVIDIA open modules' headers.** They are under
  `/usr/src/nvidia-<driver>` with the modules' `Module.symvers`, and in
  `kernel-devel.tar.gz` and the kernel-builder image at `$NVIDIA_HEADERS`, so
  out-of-tree modules that call into `nvidia.ko` can be built. See
  [Kernel headers for out-of-tree modules](docs/building-guest-os.md#kernel-headers-for-out-of-tree-modules) (#1655).

### Security

- **A new `sev-snp` disk is sealed to the running TCB.** The guest used
  sealing parameters the host had already stored in `.instance_info`, so a host
  could seal a new disk to an older TCB that stays able to derive its key.
- **Sysbox is updated to 0.7.2.** It fixes read-only bind mounts being made
  writable from inside a Sysbox container, and host files being reachable
  through symlinks while Sysbox syncs special volumes. See the
  [upstream release](https://github.com/nestybox/sysbox/releases/tag/v0.7.2)
  for the advisories.
- **Sysbox is built with grpc 1.83.2.** Upstream sysbox-mgr and sysbox-runc
  require grpc 1.75.1, which is affected by CVE-2026-33186 (#1634).
- **CNI plugins are updated to 1.10.0.** 1.3.0 was built with Go 1.20.4,
  which accounts for 36 of the 52 fixable critical Go findings in the 0.6.5
  guest image (#1634).
- **stargz-snapshotter is updated to 0.19.1.** 0.18.2 was built with Go
  1.25.6, below the fix for CVE-2025-68121 (#1634).
- **The guest authenticates the KMS before it sends a launch ticket.** First
  contact and every failover are pinned to the compose `key_provider_id` and
  a `kms:rpc` certificate during the handshake, and a supplied KMS CA also
  requires a directly signed `kms:rpc` leaf, so the request never reaches a
  server that is not the intended KMS (#1656).

### Changed

- **TDX quotes go to QGS over vsock first.** When `/etc/tdx-attest.conf`
  sets a port, `tdx-attest` asks QGS directly and falls back to configfs only
  if that fails, or uses configfs alone when `DCAP_TDX_QUOTE_CONFIGFS_PATH` is
  set. The kernel's configfs path polls once a second, so a quote took about
  1 s there and takes about 5 ms over vsock.
- **Breaking:** guest: a data disk left at older KMS key epochs is no longer
  migrated after a key rotation; boot stops instead. Start such apps from a
  fresh data disk. Migration keeps the volume key, which the old root and any
  copy of the old LUKS header reveal, so a migrated disk stays readable and
  writable by whoever holds them. `requirements.unsafe_allow_disk_migration`
  restores migration and is strongly discouraged; it has to be set in a new
  compose approved in the old and the current app epoch rows.
- **`vmm-cli update --compose` takes an app compose file.** It sends the
  `app-compose.json` written by `vmm-cli compose` unchanged instead of a Docker
  Compose file patched into the stored one, and `--prelaunch-script` and
  `--swap` are gone from `update`: run `compose` again to change them.
  `update --env-file` no longer rewrites `allowed_envs` or `launch_token_hash`
  and refuses variables the compose does not allow or an `APP_LAUNCH_TOKEN` it
  does not pin; render them with `compose --env-file`, which now also writes
  `launch_token_hash`, changing the compose hash when the env file sets
  `APP_LAUNCH_TOKEN`. `update-env` and
  `update-app-compose` are removed in favor of `update --env-file` and
  `update --compose`.
  `update --kms-encrypt-url` encrypts `--env-file` without replacing the VM's
  KMS URLs, which `--kms-url` does.
- **`app-compose.service` rejects environment variables outside
  `allowed_envs`.** It used to pass on whatever `.decrypted-env.json` held, so
  an `init_script` that adds variables to that file must now have them listed
  in `allowed_envs`. An `allowed_envs` entry that contains a `:` must now be
  a valid `NAME: spec`; such an entry used to be a name no variable could
  have, and now stops the boot.
- **The KMS auth-eth server pins contract reads to a block hash.** Each
  request reads the block it resolved by hash (EIP-1898) rather than by number,
  so the RPC endpoint must accept a block hash in `eth_call`, which the server
  checks at startup. HTTP redirects from the endpoint are refused. The server
  no longer falls back to `http://localhost:8545`: it exits unless
  `ETH_RPC_URL` or `ETH_RPC_URLS` is set.
- A failing `init_script` is reported to the VMM as a boot error.
- **Go SDK module moves to `github.com/Dstack-TEE/dstack/sdk/go/dstack`.**
  `go get` now targets the module rooted at the `dstack` package, so pkg.go.dev
  lists it under its product name instead of "go". The `dstack` package import
  path is unchanged — importers only update the module line in `go.mod`. The
  retired tappd client becomes its own module at its unchanged path
  (`sdk/go/tappd`), frozen and deprecated. The old `sdk/go` module is
  deprecated and contains no packages from v0.6.1; both new modules require
  that version, so `go get` upgrades an existing v0.6.0 pin instead of failing
  with an ambiguous import. A consumer importing both `dstack` and `tappd`
  must `go get` both new modules; the frozen tappd gets a one-time
  `sdk/go/tappd/v0.6.1` tag for exactly that. Releases tag `sdk/go/dstack/v*`
  or `sdk/go/ratls/v*`, gated by a new release workflow that also warms
  pkg.go.dev indexing.
- **AMD SEV-SNP on bare metal is no longer experimental.** The docs list it
  next to Intel TDX, GPU workloads included: the measured, fail-closed GPU gate
  gives SNP the same boot-time guarantee, and an SNP verifier checks the GPU
  requirement in the policy bound by `compose_hash` instead of the
  `gpu-attestation` event. SEV-SNP in public clouds stays unsupported.
- **nvattest is updated to 2026.11.23.** GPU drivers from CUDA 13.5 use an
  evidence format only this release parses. GPU claims now report
  `x-nvidia-gpu-claims-version: "4.0"` and add fields, so app Rego that pins
  the claims version must accept `4.0`; `measres` now fails when a device's
  firmware SVN is below the minimum its RIM declares (#1646).

### Fixed

- **`ports:` works under the `nerdctl-compose` runner.** The mkosi guest
  kernel now builds `xt_multiport`, which the CNI portmap plugin needs, and
  the runner accepts DNATed connections that Docker's `FORWARD` policy
  dropped, so published ports are reachable from outside the CVM. The kernel
  change alters the OS image measurements (#1690).
- The guest agent answers legacy `Info` without a quote on TDX guests whose
  kernel exposes the TSM measurement sysfs, so `Info` no longer queues behind
  quote callers. Callers that wait more than 10 seconds for the attestation
  queue receive HTTP 503 and can retry.
- A guest agent restart, such as a crash or a watchdog kill, no longer stops
  and restarts the app containers. The app, docker and containerd still do not
  start until the guest agent has come up, so containers with a restart policy
  no longer start before it under the `nerdctl-compose` runner either.
- The KMS auth-eth server reads the app epoch for env public keys at the
  `latest` block, so a newly registered app gets its env key at once instead
  of after finality, and an advanced app epoch never hands out the retired key.
  Key release still reads the policy block (#1644).

## [0.6.6] - 2026-11-20

### Upgrade notes

- **KMS state moves to `/var/lib/kms`.** The root keys of every epoch move out
  of `cert_dir` into the new `core.keyring_dir` (default
  `/var/lib/kms/keyring`), as `epochs/<n>/` with `root-epoch` marking the
  newest. `cert_dir` and the default listener TLS paths move from
  `/etc/kms/certs` to `/var/lib/kms/certs`. A deployment that persists
  `/etc/kms/certs` and relies on the defaults must persist `/var/lib/kms` or
  set both paths. The on-disk layout is not read from older versions, so
  upgrade by onboarding a new KMS, as before.

- **SEV-SNP verification fetches AMD's CRL.** Every SNP verification now
  needs AMD KDS, or the configured mirror, to serve `<product>/crl`, including
  evidence that carries its own certificates and used to verify offline. A
  mirror that serves only `cert_chain` and VCEKs fails every SNP verification
  as unavailable collateral until it serves the CRL too.

- **SEV-SNP needs a published TCB list.** The KMS judges an SEV-SNP TCB
  against the minimum TCB governance publishes for its CPU, and refuses an
  SEV-SNP request, its own self-authorization included, while it cannot:
  upgrade `DstackKms` and the auth API, then publish the list with
  `setSevSnpTcbRequirements` (or `sevSnpTcbRequirements` for `dstack-auth`)
  before upgrading the KMS. A KMS can cover the CPUs governance leaves out
  with `core.attestation.sev_snp_tcb_requirements_file`, and `dstack-verifier`
  judges against the same JSON in `attestation.sev_snp_tcb_requirements_file`. A host whose firmware still emits version 2
  reports, which do not name the CPU, is refused. See
  [AMD SEV-SNP](docs/amd-sev-snp.md).

- **`DstackKms` deploys apps through `appImplementation`.** The app proxy is
  now created by `DstackApp.deployProxy` and initialized by `DstackKms`, which
  keeps the proxy's creation code out of `DstackKms`, close to the 24 KB
  contract size limit. After upgrading `DstackKms`, point `setAppImplementation`
  at a current `DstackApp`, as `Upgrade.s.sol:UpgradeKms` now does. With a
  released `DstackApp` there, `deployAndRegisterApp` reverts.

- **Gateway WireGuard key proofs are off until you turn them on.** A CVM now
  proves it holds the WireGuard key it registers. Old CVMs and gateways keep
  working, and a missing proof is only logged, so the logs show when the fleet
  is ready; then require proofs with `SetWgKeyProofConfig`. The squatting it
  stops is closed only once every gateway node runs 0.6.6 and proofs are
  required (#1615).

- **The guest agent logs every API request to the serial console**: socket,
  caller pid and uid, method, status and latency, never the arguments. Whoever
  can read the console sees which internal APIs an app calls and how often
  (#1626).

### Added

- Guest agent: v0 `GetKey` takes optional `root_epoch` and `app_epoch` and
  reports the epochs it derived from, so an app can still reach a v0 key from
  before a KMS key rotation. Unset means the current epochs, as before.
  `Tappd.DeriveK256Key` shares `GetKeyArgs` and honours them too. The 0.5 line
  gets the same in 0.5.16 (#1630, #1631).
- `dstack-key-recovery`, a tool that recovers an application key from an older
  KMS root epoch for guests that cannot select one (#1632, #1633).
- KMS and verifier: the SEV-SNP TCB is judged against per-CPU minimums taken
  from the AMD security bulletins, published through the auth API or loaded
  from a JSON file (#1621, #1627, #1628).
- Gateway: CVMs prove possession of their WireGuard key at registration
  (#1615).
- Guest agent: an access log line per API request on the serial console
  (#1626).
- `formal/`: Lean 4 models and machine-checked proofs of KMS, gateway and guest
  OS logic, built in CI (#1597).

### Changed

- KMS: each root epoch keeps the attestation produced when its keys were
  generated (`epochs/<n>/root-attestation`), and key handover carries it in
  `KmsKeys.attestation`, so joined and rotated nodes keep the evidence of every
  epoch. The receiver archives it without verifying it; relying parties verify
  it. `bootstrap-info.json` is gone: `GetMeta.bootstrap_info` reports the served
  epoch's attestation. Auto-bootstrap now records the attestation too (#539).
- **Breaking:** SDKs: the SealedEnv helpers take the app epoch with no
  default. `sealEnv`/`seal_env`/`SealEnv` and
  `verifySealedEnvPublicKey`/`verify_sealed_env_public_key`/`VerifySealedEnvPublicKey`
  take `root_epoch, app_epoch` in that order, and Go's `SealEnvAtEpochs` and
  `VerifySealedEnvPublicKeyAtEpochs` and Rust's `seal_env_at_epochs` and
  `verify_sealed_env_public_key_at_epochs` are folded into them. The app epoch
  used to default to 0, so a key fetched after an app key rotation produced an
  envelope the guest could not decrypt at boot. Pass both epochs
  `GetSealedEnvPubKey` returns.
- sdk/rust (breaking): `TcbInfo` fields `mrtd` and `rtmr0`-`rtmr3` changed from `String` to `Option<String>` because the server emits null on non-TDX backends; new public fields on `TlsKeyConfig`, `EventLog` and `InfoResponse` break struct-literal construction
- sdk/rust (breaking): `TappdTcbInfo` fields `mrtd` and `rtmr0`-`rtmr3` are now
  `Option<String>` to support non-TDX guests. Persisted Borsh values must be
  decoded with the old layout before re-encoding. Rust v0 now requires an
  agent with the `Version` RPC (dstack 0.5.7 or newer) to request Ed25519 keys,
  certificate validity overrides, or application info in TLS certificates.
  Default requests are unchanged.
- sdk/js (breaking): v0 and Tappd `TcbInfo` measurement fields `mrtd` and
  `rtmr0`-`rtmr3` are typed as `string | null`, matching non-TDX responses.
  Check for `null` before using them as hex strings.
- sdk/python (breaking): `TcbInfo` fields `mrtd` and `rtmr0`-`rtmr3` are now `Optional[str]`
- sdk/rust (breaking): v0 and v1 `get_key` take a `GetKeyConfig` built with
  `GetKeyConfig::builder()`, which also carries the optional `root_epoch` and
  `app_epoch`, and for v0 the `algorithm`. Replace v0 `get_key(Some(path), None)` with
  `get_key(GetKeyConfig::builder().path(path).build())`, and v1
  `get_key(domain, algorithm)` with
  `get_key(GetKeyConfig::builder().domain(domain).algorithm(algorithm).build())`.
- SDKs: the Python, JS and Go compose-hash helpers follow one rule, taken from
  the `dstack-types` serde attributes, and agree on every app-compose vmm-cli
  and the VMM UI emit. Go's hash of such files changes, since it used to differ
  from the other SDKs. Hand-built inputs holding `null` or `false` values can
  hash differently than before: Python and Go now keep a top-level `null`,
  and JS drops `requirements.health_check: false` and similar defaults (#1508).
- SDKs: a v1 `GetKey` that selects an epoch fails if the response omits it, as
  the v0 clients do: an agent older than the epoch fields ignores the
  selectors (#1508).
- sdk/go: `ratls` verifies the versioned attestation current dstack writes,
  replays V2 runtime events, accepts only TDX quotes, and gains a `WithVerify`
  policy hook (#1508).
- sdk/go (breaking): `AppCompose.InitScript` and `AppCompose.SwapSize` changed to the named types `*InitScripts` and `*SwapSize`. Explicit empty compose slices now encode as `[]`; use nil to reproduce hashes that omitted them.

### Removed

- **Breaking:** Go and Rust SDKs: `GetKeyAtRootEpoch` and
  `get_key_at_root_epoch`. Use `GetKeyAtEpochs(ctx, domain, algorithm,
  &rootEpoch, nil)` or `get_key` with `GetKeyConfig::builder().root_epoch(n)`.

### Fixed

- Guest agent: the watchdog probe no longer reuses an idle connection the
  agent may be closing, which logged `Connection reset by peer` every few
  minutes on 0.6.5 (#1625).
- KMS: refuses to serve from an empty keyring instead of serving epoch
  `u32::MAX` (#1618).
- VMM: a dropped start request no longer leaves two QEMUs; stop, power-off and
  load recheck their state under the launch lock; the VM manifest and state
  are written atomically; a reload no longer tears down a VM created while it
  scans; and a VM that fails to load at startup is kept running instead of
  stopped as an orphan (#1609-#1614, #1616, #1617).
- Gateway: a lock or lease that is no longer held cannot delete a successor's
  or commit writes, and one stamped beyond the clock drift bound counts as
  expired; an IP stays allocated while another instance holds it; a peer
  gateway address inside this node's pool is warned about; wavekv 2.2 fixes two
  replication divergences (#1598-#1601, #1605, #1606).
- Guest: warns on an `instance_id_seed` that is not 20 bytes (#1607).
- SDKs: Tappd clients call only routes `tappd.sock` serves, and Python's
  `tdx_quote` pads short raw report data instead of failing; JS validates hex
  and handles truncated responses; Python and Rust decode `Info` with null
  registers (#1508).

### Security

- sev-snp-qvl: binds a supplied VCEK to the chip and TCB the report claims,
  and rejects ASKs revoked by AMD's CRL (#1620, #1622).
- cc-eventlog: rejects V1 runtime event names containing `:`, whose digests
  were not injective (#1596).
- Gateway: SNI sniffing honours the declared record lengths, and a CVM can no
  longer register with a gateway node's WireGuard key (#1602, #1603, #1604).

## [0.6.5] - 2026-11-15

### Upgrade notes

- **The contracts are not compatible with 0.6.4.** `AuthorizationRequest` gains
  `launchTicketHash` (see Changed), which changes the selectors of
  `authorizeApp` and `authorizeKms` and the `IAppEpochAuth` interface ID
  (`0xd33835bd` to `0xc396c1b0`). Upgrade `DstackKms`, every `DstackApp` proxy
  (and `setAppImplementation`) and auth-eth together: a 0.6.4 auth-eth with a
  0.6.5 `DstackKms`, or the reverse, denies every request, and a 0.6.5
  `DstackKms` treats a 0.6.4 `DstackApp` as a legacy policy, limited to app
  epoch 0 through `isAppAllowed`.
- **Upgrade the auth backend before the KMS.** A joining KMS needs the auth
  backend's `GET /` to report `rootCaPubkey` and an `https://` source URL.
- **Upgrade every KMS instance before `setRequireKmsLaunchTicket(true)`.**
  Older instances authorize serving through `isKmsAllowed`, which a required
  ticket refuses, so they stop serving every app.
- **KMS refuses its old listener settings.** Move `[rpc]`, `[core.admin]`,
  `[core.onboard]` `address`/`port`/`tls`, `[default]` and top-level Rocket
  settings to `[listeners.*]` (see Changed) when upgrading the KMS image.
- **Gateway refuses its old listener settings.** A hand-written `gateway.toml`
  must move its top-level listener settings, `[tls]`, `[core.admin]` and
  `[core.debug]` (see Changed) when upgrading the gateway.

### Added

- KMS: an optional `[listeners.public]` listener, off by default, serving only
  `GetMeta`, `GetAppEnvEncryptPubKey` and `GetSealedEnvPubKey`, so the guest
  listener, which releases keys, can be restricted to CVMs (#1580).
- KMS, gateway: `proxy_protocol = true` on a listener requires a PROXY v1/v2
  header on every connection and logs its source address as the client. The
  header is trusted as sent, so the listener must be reachable only through the
  proxy. prpc request logs now carry the client address as `remote` (#1582).
- Launch tickets: key release can require a secret ticket the host presents at
  launch, checked by the contract before the KMS releases anything, without
  changing the compose hash. `DstackApp.setRequireLaunchTicket`,
  `addLaunchTicket(hash, label)`, `removeLaunchTicket` and `launchTickets()`
  gate `GetAppKey` and `SignCert` at every app epoch; `DstackKms` has the same
  for KMS instances, gating only `kms_import_keys`. The hash is
  `sha256("dstack-launch-ticket/v1:" || ticket)`. The VMM stores the ticket,
  writes it to the guest's sys-config at every boot and returns only
  `VmInfo.launch_ticket_hash`; `vmm-cli launch-ticket new|hash`, `deploy
  --launch-ticket-file`, `update --launch-ticket-file|--no-launch-ticket`,
  `dstack-util get-keys --launch-ticket-file` and the web UI set it. A joining
  KMS takes its ticket in `Onboard`. Guests need OS 0.6.5, or 0.5.15 or later
  on 0.5.x. See `dstack/kms/README.md#launch-tickets` (#1577).
- auth-eth, dstack-auth: `GET /` reports `rootCaPubkey`, the CA key of the
  current root epoch (#1577).
- KMS: refused `GetAppKey`, `SignCert` and `GetKmsKey` requests are logged as
  `key release denied` on `dstack_kms::audit`, with the app, instance, caller
  and error, and `GetAppEnvEncryptPubKey`/`GetSealedEnvPubKey` as `env public
  key served` or `refused` (#1583).
- Gateway: every state-changing admin RPC and every CVM registration logs one
  line on `dstack_gateway::audit` with the operation, caller and subject
  (#1588), and every proxied connection one line on `dstack_gateway::access`
  with client, SNI, route, app, bytes and duration; disable it with
  `RUST_LOG=info,dstack_gateway::access=off` (#1589).
- vmm-cli: `DSTACK_VMM_KMS_WHITELIST_PATH` overrides the KMS whitelist path,
  `~/.dstack-vmm/kms-whitelist.json` by default (#1591).
- `dstack-verifier-wasm` (`@phala/dstack-verifier-wasm`): the TDX lite OS check
  as a self-contained wasm package for JS/TS verifiers, released separately as
  `verifier-wasm-v*` (#1555).

### Changed

- **Breaking:** KMS: listener settings move to `[listeners.*]`:
  `[listeners.default]` (`tls`, `proxy_protocol`, Rocket settings, inherited
  by every listener), `[listeners.guest]` (was `[rpc]`), `[listeners.admin]`
  (was `[core.admin]`, credentials included), `[listeners.public]` and
  `[listeners.onboard]` (`address`/`port`, was in `[core.onboard]`). The KMS
  refuses a config that still sets an old location, naming the new one. The
  old `[default]` section was never read; only `ident` moves, so responses now
  carry `Server: DStack KMS` (#1585).
- **Breaking:** gateway: listener settings move to `[listeners.*]`:
  `[listeners.default]` (Rocket settings and `proxy_protocol`, was the top
  level, now inherited by the admin and debug listeners too),
  `[listeners.guest]` (`address`, `tls`, was the top level), `[listeners.admin]`
  (was `[core.admin]`) and `[listeners.debug]` (`enabled`, was `[core.debug]
  insecure_enable_debug_rpc`). `insecure_localhost_backend` moves to
  `[core.proxy]`. The gateway refuses a config that still sets an old location,
  naming the new one; the gateway image's entrypoint writes the new one (#1587).
- **Breaking:** `IAppEpochAuth.AuthorizationRequest` gains `launchTicketHash`,
  forwarded by auth-eth and checked by dstack-auth. A required ticket refuses
  the legacy `isAppAllowed` and `isKmsAllowed` (#1577).
- KMS: onboarding pins the source's RPC certificate to the current root CA
  from its own auth backend and refuses `http://` sources, so the ticket and
  `source_token` are sent only to a KMS holding the registered roots (#1577).
- VMM: VM work directories are created with mode 0700 (#1577).
- verifier: `details.acpi_tables_verified` is `false` on an MR mismatch;
  `is_valid` is unchanged (#1555).
- mkosi OS releases no longer publish `image-hashes.txt`; MRTD, `uki_auth` and
  `boot_pcr_digest` are in the release notes table (#1573).
- dstack-auth is documented as development, testing and evaluation only: the
  host operator controls its policy file (#1576).

### Fixed

- dstack-util: `get-keys` verifies the KMS with the guest's collateral service
  and trust anchors, as system setup does, instead of the production defaults
  (#1565).
- VMM: a guest with `simulated_tee = dstack-tdx` gets the vm_config and
  measurement document of a TDX guest, so a KMS no longer refuses it with an
  MRTD mismatch (#1590).
- auth-eth: bump hono to 4.13.16 for GHSA-4m76-xfj5-7975, GHSA-h7mg-cq63-vhpq,
  GHSA-46wx-v44x-9hh2 and GHSA-4h7h-rv7c-7m2v (#1578).

## [0.6.4] - 2026-11-12

### Upgrade notes

- **Deployment order for key epochs:** upgrade the `DstackKms` and `DstackApp`
  proxies and the auth backend, register the existing roots as root epoch 0
  (`registerRootEpoch`), then roll out the KMS nodes, then guests. Keep root and
  app epochs at 0 until every KMS and guest is upgraded. See
  `dstack/kms/README.md` and `docs/deployment.md`.
- **Auth backends must serve `GET /app/:appId`**, which reports an app's current
  app epoch. The KMS reads it for `GetAppEnvEncryptPubKey` and
  `GetSealedEnvPubKey`. `auth-eth` and `dstack-auth` serve it; custom webhook
  backends must add it.
- **Upgrade KMS before guests.** 0.6.4 guests mint self-issued RA-TLS client
  certificates for KMS calls and need a 0.6.4 KMS that accepts them.
- **KMS needs a key handover path to start:** configure the admin listener
  with TLS and an admin token, or set `core.onboard.public_key_handover = true`
  (see Changed).

### Added

- DstackKms, DstackApp: TEE platform allowlists. `AuthorizationRequest` of
  `IAppEpochAuth` (the epoch-aware policy interface) carries `teeVariant`, the
  platform name the KMS reports (`dstack-tdx`, `dstack-amd-sev-snp`, ...),
  passed through unchanged by auth-eth. Each contract allows any platform until
  its owner calls `setAllowAnyTeeVariant(false)`; it then allows only the names
  set by `setAllowedTeeVariants`, from the platforms `TeeVariantPolicy` knows
  (setting an unknown one reverts). The policy covers every epoch, and a
  restricted one refuses unknown platforms and the legacy `isAppAllowed` and
  `isKmsAllowed`, whose callers report no platform. auth-eth requires
  `teeVariant` on `/authorizeKms` and `/authorizeApp`.
- KMS root and application key epochs, epoch-scoped authorization, SealedEnv
  HPKE encryption, automatic environment migration, and epoch-aware SDK key
  selection.
- dstack-auth: opt-in `allowedTcbStatuses` and `allowedAdvisoryIds` allowlists,
  applied to app and KMS requests on `/authorize*` and `/bootAuth/*`. When set,
  a `tcbStatus` outside the list, or any advisory ID outside the list, denies;
  when absent, neither is checked. `GET /` reports the configured `chainId` and
  `appImplementation`, and each decision is logged with the device ID,
  measurements and TCB status.
- guest: `key_provider: sev-snp` derives a hardware-bound seed inside an AMD
  SEV-SNP guest, so a KMS CVM on an AMD host can recover its disk and stored
  root keys after restart without SGX (#1526).

### Changed

- KMS: a KMS requires a key handover path and otherwise refuses to start,
  before onboarding or bootstrap, naming the missing setting: unless
  `core.onboard.public_key_handover = true`, set `[core.admin] enabled = true`
  and `[core.admin.tls]` with `key` and `certs`. There is no opt-out, dev auth
  included. The built-in config now enables the admin listener with TLS on the
  RPC key and certificate, so a KMS on it needs an admin token to start:
  `core.admin.auth_token`, `DSTACK_KMS_ADMIN_TOKEN`, or the new
  `core.admin.auth_token_hash` (hex SHA-256), which keeps the token out of a
  public app compose; the hash is then public, so use a high-entropy random
  token such as `openssl rand -hex 32`. When upgrading, add the admin TLS and a token, or enable
  the public handover. The `dstack-app` composes and `dstackup` generate the
  token and configure its hash; the deploy scripts publish the admin listener
  when `KMS_ADMIN_ADDR` is set.
- KMS: `core.onboard.public_key_handover` defaults to `false`, so
  `KMS.GetKmsKey` is no longer served on the public port. Onboard through the
  source's admin listener with `source_token`; a source that still onboards
  0.5.x KMS nodes must set the option to `true` until they are upgraded.
- KMS: onboarding refuses a source whose certificate carries no OS image hash,
  which drops the fallback for KMS 0.5.x sources. Join only from a 0.6+ source;
  upgrade a 0.5.x cluster to 0.6.x first.
- dstack-auth: an empty `devices` list no longer allows any device; set
  `allowAnyDevice: true` for that. An empty `osImages` list now denies every
  app instead of skipping the OS image check. Allowlists generated by
  `dstack-cli` already set both explicitly.
- Auth backends: once a root epoch other than 0 is activated, `/bootAuth/kms`
  denies a KMS that reports no root epoch, as `/bootAuth/app` already did, so
  KMS binaries predating root epochs stop serving at activation. Upgrade every
  KMS before activating a new root epoch.
- auth-eth: policy is read at the `finalized` block by default instead of
  `latest`, so on-chain changes, including revocations, take effect only once
  finalized. Set `ETH_BLOCK_TAG=latest` (or `safe`) to override; an OP-stack
  chain read through the Helios light client requires `latest`. Only
  `finalized` protects policy from reorgs: with `latest` or `safe`, a reorg can
  roll back an activation or a revocation the KMS has already acted on. The
  server refuses to start if the RPC cannot serve the configured tag.
  `ETH_FINALITY_CONFIRMATIONS` now counts back from that block.
- DstackKms, DstackApp: material approvals are per epoch. A request is decided
  on the row of the epoch it selects, so a value is revoked only once every row
  allowing it is cleared. Material setters name their rows:
  `*AtEpochs(from, to, value)` writes a range, and in `DstackApp`
  `*AtEpoch(epoch, value)` one epoch (in `DstackKms`, pass the epoch twice);
  `remove*AtEpochs(0, latest root epoch, value)` in `DstackKms` and
  `remove*AtEpochs(0, currentAppEpoch, value)` in `DstackApp` revoke a value
  everywhere. `DstackApp` reports its setters as the new ERC-165 interface
  `IAppEpochManagement` (`0x8c0524c4`). The `Manage.s.sol` scripts require
  `ROOT_EPOCH` or `APP_EPOCH`, or a `FROM_*`/`TO_*` range. `DstackApp`'s
  `allowAnyDevice` stays a single switch: `setAllowAnyDevice(bool)` covers every
  app epoch, so dropping the device restriction cannot leave an older epoch
  open to any host.
- App contracts deployed before app epochs (v0.5.x, v0.6.0) keep working with
  the upgraded `DstackKms` and KMS, which authorize them for app epoch 0 only.
  `Manage.s.sol` detects them by interface ID and calls their epoch-less
  setters. Upgrading one to the current `DstackApp` keeps its compose hashes and
  devices as app epoch 0, and its `allowAnyDevice` for every app epoch.
- DstackKms, DstackApp: ownership transfers take two steps for proxies upgraded
  from v0.5.9: `transferOwnership` nominates, and the new owner must call
  `acceptOwnership`.
- dstack-auth: `kms_export_keys` and `kms_import_keys` accept a registered
  pending root epoch, so KMS nodes can onboard a new epoch before
  `currentRootEpoch` is raised, as with the contract backend. Key-issuing
  operations stay limited to the current epoch.
- KMS: retain `GetTempCaCert`, temporary CA files and legacy handover fields so
  KMS nodes can be upgraded before existing OS images.
- dstack-util, cert-client: guests mint self-issued RA-TLS client
  certificates for KMS calls instead of fetching the temp CA and minting from
  it; the KMS authenticates the quote inside the certificate, not its issuer.
  Guests fetch the root CA with the key response and bind it to the attested
  RPC certificate, without a metadata preflight. Provider pins and the
  `key-provider` launch event (RTMR3/PCR14) retain the root identity binding.
  The new flow requires an attested KMS that accepts self-issued certificates.
- dstack-types: `KeyProvider::Kms` drops `tmp_ca_key` and `tmp_ca_cert`, so
  `.appkeys.json` no longer carries them. Files written by older images still
  parse, but out-of-tree readers that require those fields fail on new files.
- KMS: `auth-eth-bun` is renamed to `auth-eth`. The Bun webhook server moves
  from `dstack/kms/auth-eth-bun` into `dstack/kms/auth-eth`, next to the
  contracts. New releases are tagged `kms-auth-eth-v*` and published as
  `ghcr.io/dstack-tee/dstack-kms-auth-eth`; images already published as
  `ghcr.io/dstack-tee/dstack-kms-auth-eth-bun` remain available. Update image
  references and source paths in deployments.
- **Breaking:** DstackKms: reverts with custom errors such as
  `UnknownRootEpoch()` instead of revert strings, to stay under the EIP-170
  size limit. This includes `registerApp`, `setAppImplementation` and
  `deployAndRegisterApp`, whose v0.6.0 strings (`Invalid app ID`, `Invalid
  implementation address`, `DstackApp implementation not set`, `Invalid owner
  address`) become `InvalidAppId()`, `InvalidImplementationAddress()`,
  `AppImplementationNotSet()` and `InvalidOwnerAddress()`; tooling that
  matches the strings must decode the errors. Authorization rejection reasons
  are unchanged.

### Removed

- DstackKms: the epoch-less `addOsImageHash`, `removeOsImageHash`,
  `addKmsAggregatedMr`, `removeKmsAggregatedMr`, `addKmsDevice` and
  `removeKmsDevice`. Use the `*AtEpochs` forms; before any rotation,
  `addOsImageHashAtEpochs(0, 0, hash)` is the old call.
- **Breaking:** DstackApp: the epoch-less `addComposeHash`, `removeComposeHash`,
  `addDevice` and `removeDevice`, and with them
  `IAppAuthBasicManagement`: an upgraded app no longer reports interface ID
  `0x8fd37527`, and calls to those functions revert. Use the `*AtEpoch` or
  `*AtEpochs` forms (`IAppEpochManagement`); at app epoch 0,
  `addComposeHashAtEpoch(0, hash)` is the old call.
- DstackKms: `setKmsInfo`, `setKmsQuote` and `setKmsEventlog`. Root keys are
  set with `registerRootEpoch`, and each epoch's attestation lives at its
  `evidenceUrl`.
- KMS: the `auth-mock` webhook backend. For development, use the built-in
  `[core.auth_api] type = "dev"`, which allows everything.
- `auth-simple` (`dstack/kms/auth-simple`). Use `dstack-auth`, which reads the
  same config file. Differences: the TCB status and advisories are not checked
  unless `allowedTcbStatuses` / `allowedAdvisoryIds` are set (auth-simple
  defaulted to `["UpToDate"]` and `[]`); `/authorize*` requires
  `kmsContractAddr`; KMS requests are not matched against `osImages`; the
  config path and port are `--config` / `--port` flags instead of
  `AUTH_CONFIG_PATH` / `PORT`, and it binds to `127.0.0.1` by default. See
  `docs/dstack-auth-operations.md#migrating-from-auth-simple`.
- KMS: the Node `auth-eth` webhook server (`dstack/kms/auth-eth/src`) is
  removed. Use the Bun server (formerly `auth-eth-bun`, now in the same
  directory, see Changed), which serves the same webhook API and reads the
  same environment variables, except that it binds all interfaces and ignores
  `HOST`, and `PORT` defaults to 3000 from source (8000 in its image). The
  `DstackKms`/`DstackApp` contracts, Foundry tests and deployment scripts stay
  in `dstack/kms/auth-eth`. `kms/dstack-app/compose-dev.yaml` now builds
  the Bun server.

### Fixed

- kms: onboarding with or without `source_token` verifies the source's
  attestation on the connection that returns the root keys and checks local
  policy before using them. Legacy sources requiring temp-CA-issued clients
  must be upgraded.
- ra-rpc: check the TLS handshake signature when CA verification is skipped;
  `tls_no_check` is renamed to `tls_skip_ca_verification` (#1522).
- vmm: write `.instance_info` atomically, so a failed write or power loss can no
  longer drop the instance ID seed and lose the VM's disk key (#1553).
- KMS, Gateway, Verifier, auth-eth images: set explicit file modes and
  normalize timestamps so image digests no longer depend on the clone-time
  umask (#1512).

## [0.6.3] - 2026-11-01

### Upgrade notes

- **Upgrade every Gateway node before deploying the new guest image.** The
  guest-agent external API now requires scoped access. Older Gateways cannot
  authenticate health probes and drop new guests from rotation; mixed-version
  clusters can also lose guest tokens during replication. See
  [Guest Agent API access control](docs/guest-api-auth.md).
- **New guest image.** Register the 0.6.3 `os_image_hash` on chain before
  deploying it. The guest kernel, rootfs, and their measurements have changed.
- **KMS always verifies the OS image hash.** The `[core.image] verify` option
  has been removed; a leftover key is ignored (#1497).

### Security

- guest OS: disable automatic GPT partition discovery and host-supplied system
  credentials on the measured kernel command line. Remove production systemd
  generators that act on host-controlled, unmeasured input; pin the allowed
  generator set and assert the hardening configuration during builds. Includes
  the unreleased 0.6.2 fixes for GHSA-c79w-3x5w-gmm5.
- guest-agent: gate every external API route by scopes granted through signed
  Ed25519 JWTs or `[cvm.guest_agent_api].anonymous_scopes`. No scopes are
  anonymous by default; app SDKs keep using the internal Unix socket. The
  measured `public_logs`, `public_sysinfo`, and `public_tcbinfo` settings still
  control what may leave the TEE (#1469).
- KMS: always verify `os_image_hash`, including its policy and identity-event
  bindings (#1497).
- TPM: bound allocations and loops driven by TPM replies, reject undersized
  response headers, and handle non-progressing handle enumeration (#1477,
  #1481).
- guest OS, service images, KMS auth backends, and SDK locks: update CA trust
  stores and TLS dependencies for emSign distrust; remove the obsolete KMS
  compose file that pinned vulnerable images (#1463–#1467, #1470, #1492).
- guest OS: update the mkosi kernel to 6.18.59; update Rust and npm dependencies
  for published security advisories (#1473, #1493–#1496, #1502).

### Added

- guest: `requirements.ephemeral_data_disk` starts every boot with an empty
  data disk, formatted before app code runs (#1461).
- guest OS: ship the kernel build tree under `/usr/src/linux-headers-<release>`
  with `/lib/modules/<release>/build` pointing to it (#1501).
- guest OS: enable transparent huge pages with the `madvise` default, read-only
  file THP, opt-in Multi-Gen LRU and BBR, and deferred page initialization
  (#1503, #1504).
- guest OS: enable EROFS, ublk, and alternative streamed container-layer
  backends (#1509).
- KMS: publish the Bun-based auth-eth backend image (#1452).

### Fixed

- guest: keep verity volumes out of data-disk discovery, including volumes
  created by older releases, and use distinct partition labels (#1459).
- guest OS: update Sysbox to 0.7.1 and use idmapped overlay mounts so container
  rootfs writes persist across restarts and failed starts do not corrupt
  ownership (#1489).
- SEV-SNP: coalesce concurrent endorsement-certificate fetches and return HTTP
  503 for unavailable AMD endorsements rather than declaring quotes invalid
  (#1484).
- KMS: recover onboarding after repeated clicks or lost provisioning responses,
  clear measurement cache entries by their actual filenames, and increase the
  Bun auth webhook idle timeout (#1453, #1460, #1471).
- guest-agent: saturate oversized log durations instead of overflowing (#1478).
- vmm/verifier: measure guest NUMA nodes without PXB expanders; validate image
  names before writing VM manifests (#1458, #1476).
- gateway: require canonical port numbers in SNI; validate gateway WireGuard
  fields before rendering configuration (#1451, #1472).
- TDX: add read/write timeouts for QGS vsock requests (#1454).
- Go SDK: match compose hashing for U+2028 and U+2029 (#1479).

### Changed

- vmm: enable the QMP socket by default for newly started CVMs; set
  `qmp_socket = false` to opt out (#1450).
- vmm: disable GPU `sanitize_on_attach` by default (#1455).
- guest OS: decompress squashfs file data directly into the page cache using
  per-CPU decompressors (#1506).
- gateway: use a guest-issued, ten-year API token that remains valid while
  registration is unavailable (#1499, #1500).
- dependencies: update dcap-qvl to 0.7.0; build JS and Python SDK releases from
  locked dependencies (#1480, #1498).

## [0.6.1] - 2026-10-12

dstack 0.6.1 is a security release. Upgrade the guest OS, KMS, and verifier.

### Upgrade notes

- **New guest image.** Register the 0.6.1 `os_image_hash` on chain before
  deploying 0.6.1 images

### Security

- guest-agent: `/logs/<container_name>` rejects names that are not valid Docker
  container names, so a crafted name can no longer reach a different Docker
  API endpoint (#1442)
- KMS and verifier: a request `vm_config` must match the attested copy, and a
  config has one layout. On AMD SEV-SNP the competing copies let a `SignCert`
  request pass authorization with one `os_image_hash` and obtain a certificate
  claiming another (#1430)

### Added

- verifier: measure multi-node NUMA layouts of hugepage VMs through
  `vm_config.numa_nodes`; the VMM orders guest NUMA nodes by host node and
  records the memory QEMU actually allocates, so such VMs now verify (#1418)
- verifier: `vm_config.extra_root_devices` describes root-bus devices that a
  `qemu_path` wrapper appends, so their DSDT entries can be measured (#1424)
- vmm: `passt` networking is back. Each passt runs as a sidecar of the VM
  launcher and talks to QEMU over a socketpair; see
  `docs/passt-networking.md` (#1422, #1423)
- vmm: per-VM `annotations` for host-side tooling, stored in the VM manifest
  and never passed to the guest or measured (#1419, #1421)

### Changed

- sdk/simulator: use the GHCR openssh installer image (#1417)
- dependency updates: rustls 0.23.45 in the Rust SDK, hickory-resolver 0.26.2,
  and npm packages in KMS auth-eth and the VMM UI (#1429, #1432, #1434, #1436,
  #1438, #1439, #1440)

## [0.6.0] - 2026-09-28

> [!IMPORTANT]
> dstack 0.6.0 is the first release from the monorepo. Each component is
> released under its own tag in `Dstack-TEE/dstack`: `mkosi-os-v0.6.0` for the
> guest OS image, and `kms-v0.6.0`, `gateway-v0.6.0` and `verifier-v0.6.0` for
> the services, whose container images now publish to `ghcr.io/dstack-tee`.
> Guest OS releases before 0.6.0 remain in `Dstack-TEE/meta-dstack`.

### Highlights

- a versioned guest API, `dstack.guest.v1`, with domain-separated key
  derivation, GPU evidence, and one attestation entry point on every platform.
  The v0 API is frozen at v0.5.11 and keeps working unchanged
- a unified attestation model for Intel TDX, AMD SEV-SNP, AWS Nitro Enclaves,
  AWS NitroTPM, GCP Confidential VMs, and development simulators
- canonical event log v2 and manifest-based OS and workload policy
  verification
- a Debian/mkosi guest OS as the default, reproducible build backend,
  superseding Yocto
- VMM-managed networking with netd, macvtap, vhost-net multiqueue, and libvirt
  network filters
- Gateway application health checks, WaveKV v2, simultaneous CVM connections
  to multiple Gateway clusters, and credential-free certificate issuance with
  `dns-persist-01` (experimental)
- local key providers, external attestation root CAs, dm-verity volumes, and
  data disks that return deleted blocks to the host
- shared authentication across the VMM, Gateway, and KMS administrative APIs
- a security hardening pass across every component

### Upgrade notes

See [docs/upgrading-to-0.6.md](docs/upgrading-to-0.6.md) for the upgrade
procedure.

- **Every measurement changes.** Register the new `os_image_hash` on chain
  before deploying 0.6.0 images. The VMM now defaults `qemu_hotplug_off` to
  `true`, which changes the ACPI tables and RTMRs of every CVM on its next
  start, whatever its image; update any allowlist that pins MRs, or set it
  back to `false` on hosts without GPUs (#1387)
- **Apps on the 0.6.0 guest image:** `pre_launch_script` runs under
  `set -euo pipefail`; a GPU CVM must pass GPU attestation to boot unless
  `requirements.gpu_policy.attest_gpu` is false; legacy iptables is gone;
  environment variables arrive byte for byte instead of with `\n` escaped;
  and an encrypted environment that cannot be decrypted stops the boot
- **v1 keys differ from v0 keys.** Existing apps keep their keys on the
  unversioned (v0) paths. Moving to v1 `GetKey` needs an asset migration
  signed by the old key; see `docs/guest-api-v1.md`. v1 attestations and
  v1-issued RA-TLS certificates need KMS and verifiers 0.5.9 or later
- **SDKs:** `DstackClient` now means `DstackClientV1`; name `DstackClientV0`
  to stay on v0. Deep imports of the v0 modules gain a `_v0` suffix, and the
  Python v0 client emits a `DeprecationWarning`
- **Guest agent:** `EmitEvent` always fails; bind app data through
  `report_data` instead. `GetQuote` answers on Intel TDX only; use `Attest`
  elsewhere
- **KMS:** Nitro Enclave key release needs `nitro_enclave_key_release = true`
  (#1303), and the Nitro Enclave `device_id` is now `sha256(PCR4)`, so
  `DstackApp` contracts with `allowAnyDevice = false` must add the new value
  (#1302). Root-key handover moves to the admin listener; turn off
  `core.onboard.public_key_handover` once every node is upgraded (#1307)
- **Admin APIs fail closed:** a KMS or Gateway with its admin API enabled
  but no `auth_token` or `htpasswd_file` refuses to start. The VMM's `[auth]`
  now guards the whole API and web UI
- **Gateway:** roll nodes one at a time; 0.5.x and 0.6.0 nodes serve traffic
  but do not sync until every node is upgraded.
  `core.debug.insecure_skip_attestation` is gone, and a gateway
  without a guest agent no longer starts (#1148). A certificate configured in
  `[core.proxy]` is ignored; install it with `Admin.ImportCert` (#1239)
- **VMM:** a 0.5.x app that sets `key_provider_id` cannot boot its 0.5.x
  image on a 0.6.0 VMM; move it to the 0.6.0 image with the host. Upgrade
  netd together with the VMM, and before it on hosts running
  bridge or macvtap VMs (#1145, #1217)
- **Images:** component images publish to `ghcr.io/dstack-tee/<component>`
  (#1222). `dstackup` digest-pins its default KMS image, so fresh installs
  register a different KMS app id
- **certbot:** every renewal uses a new private key; update DANE/TLSA or SPKI
  pins on each renewal

### Added

#### Guest API v1 and SDKs

- guest-agent: the versioned API `dstack.guest.v1`, served at `/v1` on the
  internal socket (`IssueCert`, `GetKey`, `Attest`, `AttestGpu`, `Info`,
  `Version`) and at `/prpc/v1` on the external listener (`Info`, `Version`,
  `Health`). Specified byte for byte in `docs/guest-api-v1.md` (#1116)
- guest-agent: v1 `GetKey` derives keys with a domain-separated KDF, so the
  two curves no longer share a secret, and its signature-chain claim cannot be
  forged through the v0 surface (#1116)
- guest-agent: v1 `Attest` returns the boot-time GPU attestation evidence on
  request, and `AttestGpu` collects fresh GPU evidence against a caller's
  nonce (#1111, #1112)
- guest-agent: v1 `Attest` and `IssueCert` always use the MessagePack
  attestation schema (#1207)
- guest-agent: a `GpuInfo` RPC for GPU telemetry (#1178)
- sdk: every SDK ships `DstackClientV0` for the frozen v0 surface and
  `DstackClientV1` for v1. Neither verifies signature chains locally; relying
  parties verify against `docs/guest-api-v1.md` (#1110, #1120)
- sdk: the Go SDK's `AppCompose` gains `init_script`, `storage_fs`,
  `swap_size`, `event_log_version`, `port_policy` and `verity_volumes`, and
  Go and Python gain `gpu_policy` (#1092)

#### Attestation and platform support

- AMD SEV-SNP image conversion, measurement, verification, and simulator
  support (#703)
- AWS Nitro Enclave attestation platform specification and simulator support
  (#753)
- GCP instance identity binding and unified OS image hash verification
  (#726, #757)
- native TEE interfaces and a common TEE variant API (#743, #808)
- unified Intel TDX measurement and attestation handling, including ACPI
  measurement support (#742, #762, #769)
- manifest-versioned OS policy, launch token, and GPU verification requirements
  (#754, #763, #765)
- canonical JSON event log v2 with stricter event integrity validation
  (#646, #879, #1038)
- external attestation root CA support (#806)
- seeded and deterministic simulator attestation for reproducible tests (#964)
- ACPI measurement and diagnosis implemented in Rust, including DSDT
  generation for lite TDX images (#943, #1048, #1051, #1052, #1053)
- the TDX measurement document carries the kernel command line, and `auto`
  TDX attestation follows the image rather than guest RAM (#1199, #1200)
- guest images normalize the Linux setup header, so the kernel measurement no
  longer depends on the host's QEMU (#1189, #1229)
- the measured `gpu-attestation` event reports the GPUs' debug and secure
  boot status (#1318), and a measured event records whether the data disk is
  encrypted (#1326)

#### VMM and networking

- VMM networking RPCs for preparing and managing guest networking (#756)
- a netd-based macvtap networking backend with systemd socket activation
  (#1061, #1068, #1069)
- libvirt network filters and guest netfilter support (#837, #1042)
- validation and restriction of requested guest networking modes (#1068)
- virtio-net on vhost-net with configurable queue pairs, off by default
  (#1145)
- port mappings can name a NIC index (#1213)
- local key provider support (#788)
- development TDX and software TPM environments (#780, #798)
- TSM provider configuration through environment variables (#782)
- release discovery API for `dstackup` (#805)
- array-form `init_script` support (#975)
- image backend provenance tracking (#1073)
- a host-side data disk preallocation option (#1230)
- GPU listing for Hopper and Blackwell GPUs (#1161)
- a status filter in the console instance list (#1193)
- shared API authentication (`dstack-api-auth`) for the VMM HTTP, pRPC and UI
  surface and for Gateway and KMS administration (#796)

#### Gateway and certificates

- opt-in application health checks: an app sets
  `requirements.health_check`, and the Gateway keeps instances that report
  unhealthy out of app-id load balancing. Health comes from the app's Compose
  healthchecks or from a `health_status_file` the app writes. See
  `docs/app-health-checks.md` (#1079)
- `Admin.SetInstanceReady` takes an instance out of rotation without stopping
  it, and `Admin.Status` reports whether health gating is on (#1078)
- opt-in `dns-persist-01` certificate validation, which issues certificates
  without DNS provider credentials. Experimental; see
  `docs/certbot-dns-persist-01.md` (#1132)
- WaveKV v2 with deterministic conflict resolution. A 0.5.x data directory
  is migrated in place; 0.5.x and 0.6.0 nodes do not sync with each other
  (#1031, #1067)
- simultaneous CVM connections to multiple Gateway clusters (#1060)
- a Prometheus metrics endpoint (#1037), with sync rejection and node
  liveness metrics (#1100, #1102)
- administrative recovery APIs (#1046)
- DNS-based application address resolution (#921)
- Certbot DNS API endpoint (#925)
- `Admin.ImportCert` installs a certificate issued elsewhere into the
  replicated store (#1239)

#### Storage and guest OS

- integrity-protected dm-verity volumes (#752)
- production and development OS image flavors
- a Debian/mkosi guest OS build with Docker caching and parallel SquashFS
  generation, now the default backend (#816, #828, #833, #834, #1208)
- the guest kernel build tree and a matching kernel module builder image,
  `ghcr.io/dstack-tee/dstack-kernel-builder`, for out-of-tree modules (#1226)
- NVIDIA kernel module options derived from the GPU topology (#1157)
- TDX guest scaling knobs: batched wake-queue IPIs and paravirtual single
  IPIs, on by default (#1219)
- the traffic control and checkpoint/restore kernel features Incus needs
  (#1182)
- SELinux policy parity for guest services (#1043)
- reproducible NVIDIA attestation tooling and improved GPU certificate
  verification (#789, #791, #813)

#### Tooling

- tag-driven release workflows for the Rust, JavaScript, Python, and Go SDKs
  (#686, #691, #692)
- Rust SDK releases decoupled from the main workspace (#785)
- API parity improvements for the JavaScript and Python SDKs (#690, #695)
- `dstack-util decrypt` for decrypting protected payloads (#1054)
- measured boot and attestation diagnostics (#943)
- OCI source metadata on published images (#1190)

### Changed

- merged the former dstack and guest OS repositories into one monorepo (#770)
- renamed the default development branch to `next` and updated CI accordingly
  (#1025, #1026)
- unified platform-specific attestation paths behind common verification and
  policy interfaces
- moved KMS administrative APIs to a dedicated administration listener (#802)
- allowed application IDs to be derived without KMS availability (#714)
- added failover and multiple-service support to Gateway and KMS endpoint
  configuration
- changed event serialization to canonical, named encodings with stricter
  validation
- added explicit release identity and backend provenance to OS artifacts
- guest-agent: the unversioned API is frozen at v0.5.11. Additions made after
  v0.5.11 that never shipped in a release moved to v1 (#1116)
- guest-agent: `GetQuote` answers on Intel TDX only, and its `attestation`
  field is removed; use `Attest` on other platforms (#1107)
- guest-agent: the `/metrics` endpoint adds conventional `dstack_guest_*`
  names; the old names remain for one release (#1103)
- sdk: v1 byte fields use each language's byte type instead of hex strings;
  the JSON wire format is unchanged (#1124)
- sdk: the v0 modules are renamed with a `_v0` suffix, and the v0 clients are
  marked deprecated in each language's tooling (#1122)
- sdk: the v1 SDKs agree with each other: Go's `IssueCert` defaults
  `usage_server_auth` to true, and JavaScript drops its `asUint8Array()`
  accessors (#1120)
- vmm: `qemu_hotplug_off` defaults to `true`, and ACPI generation rejects PCI
  hotplug with GPU or NVSwitch root ports (#1387)
- vmm: the KMS and Gateway URL lists written to each CVM are shuffled, so new
  CVMs spread their requests across service nodes (#1097)
- vmm: netd is served as a pRPC service with one method per operation (#1217)
- dstack-util: a CVM re-registers with the Gateway node that last accepted it
  before trying the others (#1093)
- kms: RA-TLS clients are authenticated by their attestation rather than by
  certificate issuer; `[rpc.tls.mutual]` is dropped from `kms.toml` (#1106)
- kms: root-key handover is served as `Admin.GetKmsKey`, and onboarding takes
  the source operator's token (#1307)
- kms: key release for AWS Nitro Enclaves is opt-in, like SEV-SNP and NitroTPM
  (#1303)
- attest: the AWS Nitro Enclave `device_id` is derived from the attested PCR4
  (#1302)
- gateway: WireGuard configuration is applied by a background worker instead
  of under the routing lock (#1308)
- certbot: every renewal is issued under a new private key, and the live
  certificate and key are swapped atomically (#1241)
- http-client: HTTP clients are shared instead of built per request (#1079)
- dstackup: the default KMS image is pinned by digest (#1250)
- release: component images publish to `ghcr.io/dstack-tee` instead of
  Docker Hub (#1222)
- os: the guest kernel's SWIOTLB bounce buffer grows at runtime, and upstream
  DMA fixes for confidential guests are backported (#1192, #1194)
- os: mkosi images use an NTS-only chrony configuration (#1354)
- os/yocto: nerdctl 2.3.5, which honours Compose `healthcheck:` (#1083)

### Deprecated

- os: the Yocto guest OS backend (`os/yocto/`), in favor of mkosi. `make
  os-image` builds with mkosi; Yocto builds move to `make os-image-yocto`
  (#1208)

### Removed

- guest-agent: `EmitEvent` no longer records anything and always fails, since
  runtime RTMR3 events are system-owned (#1116)
- gateway: `core.debug.insecure_skip_attestation` (#1148)
- gateway: the `[core.proxy]` `cert_chain`, `cert_key`, `base_domain`,
  `external_port` and `tappd_port` settings, none of which took effect any
  more (#1239, #1375)
- gateway: the legacy debug key (#999)
- vmm: legacy port-forward management, in favor of VMM-managed networking
  (#795)
- vmm: pulling guest images from an OCI registry (#1282)
- verifier: the `debug` request field and the `acpi_tables` and `rtmr_debug`
  response fields (#1332)
- sdk: `TlsKeyOptions.path` in the JavaScript SDK, which was never read
  (#1120)
- obsolete SEV text digest handling (#764)

### Security

- added LUKS2 keyslot bounds checking and stopped passing storage keys through
  process arguments (#799, #886)
- enforced restrictive permissions and atomic updates for KMS, guest, Gateway,
  certificate, attestation, and TPM key material, including boot-time secrets,
  certbot keys and the `vmm-cli` credential file (#1233, #1241, #1390)
- added archive extraction, image artifact, console log, registry layer, and
  filesystem path confinement
- strengthened RA-TLS validation, including certificate/key matching, security
  profiles, application extensions, and unattested certificate rejection; an
  app certificate can no longer authenticate as the KMS (#1255)
- hardened KMS node authorization, Ethereum authentication, policy auditing,
  endpoint redaction, and bootstrap. The KMS refuses to auto-bootstrap over
  existing root keys (#1305), bounds its inputs to the auth backend (#1310,
  #1311, #1365), reads each auth-eth decision from a single block (#1314), and
  fails closed on an empty device allowlist or an unknown `MOCK_POLICY`
  (#1344, #1391)
- removed the Gateway debug key and restricted private host APIs
- added stricter quote size, report-data, trailing-byte, event ordering, and
  event-preimage validation
- improved WireGuard public key validation and Gateway registration collision
  handling
- bounded parsing of untrusted bytes in `dstack-mr`, SEV-SNP and TPM
  verification, and collateral fetching, which only reaches allowlisted hosts
  (#1231, #1236, #1238, #1267, #1279, #1404)
- the verifier rejects SEV-SNP guests with unsupported `SEV_FEATURES` such as
  `DebugSwap`, and checks downloaded OS images end to end before caching them
  (#1275, #1337)
- the key provider re-checks TD attributes before provisioning (#1242)
- the guest fails closed when an encrypted environment cannot be decrypted
  (#1340), and a container can no longer crash the guest agent or make an
  anonymous `Info` call trigger a quote (#1256, #1263)
- `docker compose --remove-orphans` no longer deletes live containers when a
  compose file uses `include` (#1254)
- the Gateway rejects malformed SNI values and sync envelopes that claim its
  own node id, and a short TLS record on port 443 no longer aborts it (#1278,
  #1284, #1380)
- the VMM enforces the port mapping policy on `update_vm`, restricts listed
  GPUs to the node's offered devices, and bounds guest-reported event names
  (#1286, #1346, #1363)
- guest-agent calls from the VMM and the Gateway are bounded in time and
  response size (#1095)
- caller-supplied text can no longer forge log lines (#1401, #1407)
- release builds use `--locked`, CI actions and the release BuildKit image are
  pinned by digest, and the KMS onboarding page and VMM console pin their
  front-end dependencies by integrity (#1389, #1393, #1395, #1396, #1398,
  #1403)

### Fixed

- data disks release deleted blocks back to the host through ZFS or ext4,
  dm-crypt and QEMU. Discard is on by default; set `storage_discard: false`
  to disable it (#1175)
- a GPU CVM using the TPM key provider can reboot again (#1410)
- sdk: compose-hash helpers in Go and Python no longer drop unknown
  app-compose fields, Go no longer HTML-escapes `<`, `>` and `&`, and Python
  no longer mutates its input, so every SDK produces the digest that is
  whitelisted on chain (#1079, #1092)
- sdk: the Python and JavaScript wallet adapters reject TLS-key responses,
  which derived the same wallet from different keys (#1283)
- sdk: the JavaScript and Rust clients report HTTP errors with the status and
  the server's message, and JavaScript v0 methods reject on failure instead
  of resolving to empty objects (#1120)
- sdk: the JavaScript transport sends and reads non-ASCII payloads correctly
  and reports timeouts as timeouts (#1120)
- certbot: a certificate for both a name and its wildcard can be issued over
  `dns-01`, and editing `domains` triggers a reissue (#1136, #1137)
- gateway: a new cluster registers a single ACME account (#1138)
- gateway: a node removed with `RemoveNode` stays out until an operator
  re-admits it (#1100)
- gateway: KV tombstones are garbage-collected (#1099)
- gateway: `Admin.RemoveCvm` no longer reports a successful removal as failed
  (#1088)
- fixed VMM CID allocation and reload behavior, including stopped VMs and
  bounded allocation windows
- fixed VM restart policies, one-shot failure handling, stopped-VM resizing,
  host port conflicts, serial log limits, and encrypted KMS URL propagation;
  a VM that is still stopping starts once QEMU has exited (#1414)
- fixed simulator races and measurement inconsistencies across TPM, NitroTPM,
  Intel TDX, AMD SEV-SNP, and GCP vTPM environments
- fixed guest startup and credential refresh during temporary Gateway or KMS
  outages
- fixed Gateway certificate reload, certificate ordering, ACME credential
  recovery, CAA reconciliation, DNS timing, peer synchronization, and
  registration consistency, and moved KV store access off the routing lock
  (#1253, #1262, #1265, #1385, #1386)
- fixed KMS CA persistence across restarts, repeated onboarding, authorization
  locking, endpoint failover, and certificate log handling; an interrupted
  bootstrap can be redone (#1309)
- fixed verifier configuration precedence, cache versioning, archive
  confinement, development trust labels, one-shot output, and historical image
  verification; the measurement cache is bounded and downloads are retried
  (#1334, #1369, #1388)
- fixed GPU reset and VFIO sanitization, including PCI secondary bus reset
  handling (#1065)
- fixed guest boot ordering, so the app starts only after `dstack-prepare`
  and the guest agent, and an interrupted data disk initialization is redone
  (#1322, #1324, #1328, #1339)
- fixed OS image release metadata so `/etc/os-release` and release artifacts
  consistently identify dstack 0.6.0 (#1076)

## [0.5.5] - 2025-10-20

### Added
- SDK sync agent for automated protobuf schema synchronization (#366)
- dstack-verifier CLI tool with OS image hash verification (#341)
- built-in swap configuration support for CVMs (#348, #357, #358)
- support for ext4 filesystem type on storage (#348)
- size-parser crate for handling size configurations (#355)
- init_script support in app-compose.json (#337)
- cache for verifier (#341)
- Add QEMU version and image name in VmConfig (#340)
- documentation for minimum version of each compose field (#363)

### Changed
- max app compose size increased to 256K (#349)
- default timeout increased to 3 secs for python SDK (#339)
- auto reconnect when WireGuard gets stuck (#350)
- put filesystem type in RTMR3 event log (#348)
- read QEMU path from /etc/dstack/client.conf (#332)
- refactor sys-config generation code (#351)
- when formatting app_url, skip port if it's 443 (#326)
- update docker organization references (#342, #343)
- RA-TLS: add KeyCertSign and CrlSign usages for CA cert (#320)

### Fixed
- guest-agent: request demo cert lazily
- VmConfig decode error (#347)
- potential panic due to int overflow in dstack-mr (#345)
- SDK issues - marked rootfs_hash optional (#339)

### Removed
- docker_config field from app-compose.json (#374)

## [0.5.4] - 2025-09-01

### Security
- Fixed LUKS header validation security vulnerability (GHSA-jxq2-hpw3-m5wf)

### Added
- Support for generating borsh schema for public types (#302)
- Python SDK v0.5.0 with async support
- Auth backend examples (auth-mock, auth-eth-bun)
- Support for passt as network egress
- Support for more than 255 CPUs
- SPDX license annotations
- Security audit report and documentation
- Media kit and branding updates
- gRPC proxy support for gateway
- Browser compatibility for JS SDK
- git-cliff based changelog generation
- CONTRIBUTING.md documentation

### Changed
- Better error reporting for TDX quote errors
- Moved generated prpc files to OUT_DIR
- Refactored dstack-sdk into two crates for no_std support
- Updated various dependencies (sha.js, elliptic, tokio, etc.)
- Improved vmm with one-shot support
- Updated documentation for non-KMS app access
- Consolidated dstack branding capitalization

### Fixed
- Warnings and clippy issues
- Networking configuration issues
- Typing errors in Python SDK
- Compilation errors in supervisor
- Reserved IP allocation issues

### Contributors
New contributors in this release:
- @DSharifi
- @pbeza
- @bravesasha
- @Olexandr88
- @crStiv

## [0.5.3] - 2025-06-24

### Added
- Add doc design-and-hardening-decisions.md by @kvinwang
- Add doc cvm-boundaries.md by @kvinwang
- Add ERC-165 support with hardcoded interface IDs by @Leechael
- Add warning for dev kms by @kvinwang
- Add script to config firewall for qemu by @kvinwang

### Changed
- Bump version to 0.5.3 by @kvinwang
- Merge pull request #225 from Dstack-TEE/license by @h4x3rotab in [#225](https://github.com/Dstack-TEE/dstack/pull/225)
- Create LICENSE by @h4x3rotab
- Merge pull request #221 from Dstack-TEE/doc-harden by @kvinwang in [#221](https://github.com/Dstack-TEE/dstack/pull/221)
- Update dcap-qvl to 0.3.0 by @kvinwang
- Default max disk size to 10T by @kvinwang
- Merge pull request #220 from Dstack-TEE/feat-gateway-admin-rpc-get-meta-v05x by @Leechael in [#220](https://github.com/Dstack-TEE/dstack/pull/220)
- Merge pull request #216 from Dstack-TEE/doc-cvm-boundaries by @kvinwang in [#216](https://github.com/Dstack-TEE/dstack/pull/216)
- Merge pull request #215 from Dstack-TEE/sec-guide by @kvinwang in [#215](https://github.com/Dstack-TEE/dstack/pull/215)
- Merge branch 'master' into sec-guide by @kvinwang
- Add security guide by @kvinwang
- Merge pull request #217 from Dstack-TEE/add-reprobuid-note by @kvinwang in [#217](https://github.com/Dstack-TEE/dstack/pull/217)
- Add link to reproducible build by @kvinwang
- Merge pull request #213 from Dstack-TEE/kms-erc-165-support by @Leechael in [#213](https://github.com/Dstack-TEE/dstack/pull/213)
- Remove duplicate code. by @Leechael
- Update kms auth related docs by @Leechael
- Commands in hardhat.config.ts by @Leechael
- Build error. by @Leechael
- Update typechain-types. by @Leechael
- Add C code source URL by @kvinwang
- Add security guide by @kvinwang
- Better deployment script by @kvinwang
- Don't copy symbol link files by @kvinwang
- Merge pull request #212 from Dstack-TEE/impl-up-user-config by @kvinwang in [#212](https://github.com/Dstack-TEE/dstack/pull/212)
- Implement update user_config in UI and CLI by @kvinwang
- Merge pull request #199 from Dstack-TEE/config-fw by @Leechael in [#199](https://github.com/Dstack-TEE/dstack/pull/199)
- Update comments by @kvinwang
- Correct checking symlink existance by @kvinwang
- Merge pull request #207 from Dstack-TEE/gw-rt by @kvinwang in [#207](https://github.com/Dstack-TEE/dstack/pull/207)
- Seperate proxy runtime from Rocket by @kvinwang
- Use jemalloc by @kvinwang
- Merge pull request #210 from Dstack-TEE/vmm-gpu-attach-all-opt by @kvinwang in [#210](https://github.com/Dstack-TEE/dstack/pull/210)
- Optional disable attach all gpus by @kvinwang
- Merge pull request #204 from Dstack-TEE/gw-reload-cert by @kvinwang in [#204](https://github.com/Dstack-TEE/dstack/pull/204)
- Fix unit tests by @kvinwang
- Hot reload TLS certificate by @kvinwang
- Add helper function reload_certs by @kvinwang
- Merge pull request #203 from Dstack-TEE/gw-health by @kvinwang in [#203](https://github.com/Dstack-TEE/dstack/pull/203)
- Add health check endpoint by @kvinwang
- Merge pull request #202 from Dstack-TEE/config-tls-ver by @kvinwang in [#202](https://github.com/Dstack-TEE/dstack/pull/202)
- Cargo fmt by @kvinwang
- Configrable tls version and crypto provider by @kvinwang
- Extract create acceptor to a function by @kvinwang
- Merge pull request #205 from Dstack-TEE/vmm-cfg-id by @kvinwang in [#205](https://github.com/Dstack-TEE/dstack/pull/205)
- Only set mr_config_id for supported images by @kvinwang
- Update dstack version to 0.5.2 in docs by @kvinwang
- Merge branch 'gw-no-status' by @kvinwang in [#198](https://github.com/Dstack-TEE/dstack/pull/198)
- Move rpc status/info to admin port by @kvinwang
- Fix tboot.service in dep by @kvinwang

### Fixed
- Move get_meta to admin API. by @Leechael
- Fix test cases for AppAuth test. by @Leechael

### Removed
- Remove unused field bootstraped from InstanceInfo by @kvinwang
- Remove head from dstack-util show by @kvinwang

## [0.5.2] - 2025-06-04

### Added
- Add optional appAuthImplementation setting in initialize by @Leechael
- Add AI generated cheatsheet. by @Leechael
- Add add deploy factory support to KmsAuth by @Leechael
- Add initializeWithData to AppAuth by @Leechael
- Add debug hints for download_image by @Leechael
- Add gateway_app_id to KMS.GetMetaResponse by @Leechael
- Add get_compose_hash endpoint for compose-hash check. by @Leechael
- Added detail in error message for destination issue debugging. by @Leechael
- Adds docstrings by @tuddman

### Changed
- Dstack v0.5.2 by @kvinwang in [#196](https://github.com/Dstack-TEE/dstack/pull/196)
- Merge pull request #195 from Dstack-TEE/mr_config_id_v2 by @kvinwang in [#195](https://github.com/Dstack-TEE/dstack/pull/195)
- Better way to get td report by @kvinwang
- Implement mr_config_id v2 by @kvinwang
- Merge pull request #181 from Dstack-TEE/feat/gateway-rpc-domain-and-kms-info-enhancements by @kvinwang in [#181](https://github.com/Dstack-TEE/dstack/pull/181)
- Merge pull request #182 from Dstack-TEE/imp-app-auth-contract by @Leechael in [#182](https://github.com/Dstack-TEE/dstack/pull/182)
- Code review feedback. by @Leechael
- Update typechain-types by @Leechael
- Update deploy script & cheatsheet docs. by @Leechael
- _registerAppInternal. by @Leechael
- Remove redundant initialization code. by @Leechael
- Expose app implementation address by @Leechael
- Update generated assets. by @Leechael
- Clippy by @Leechael
- Chore（gateway): Add debug log for AcmeClient. by @Leechael
- Expose more metadata in GetMeta API. by @Leechael
- Fmt by @Leechael
- Allows to configure RPC_DOMAIN optionally by @Leechael
- Merge pull request #177 from Dstack-TEE/cvm-kms-url by @kvinwang in [#177](https://github.com/Dstack-TEE/dstack/pull/177)
- Merge pull request #179 from Dstack-TEE/fix-vmm-cli by @Leechael in [#179](https://github.com/Dstack-TEE/dstack/pull/179)
- Update_vm_env with custom kms_urls by @Leechael
- Support for set kms/gw urls for individual CVM by @kvinwang
- Merge pull request #193 from near-bookrock/master by @kvinwang in [#193](https://github.com/Dstack-TEE/dstack/pull/193)
- Merge branch 'master' into master by @near-bookrock
- Merge pull request #194 from tuddman/rust-sdk-docstrings by @kvinwang in [#194](https://github.com/Dstack-TEE/dstack/pull/194)
- Vmm ui: Fix gpu mode display in upgrade panel by @kvinwang
- Use rbind mount by @kvinwang
- Merge pull request #192 from Dstack-TEE/fix-log-span by @kvinwang in [#192](https://github.com/Dstack-TEE/dstack/pull/192)
- Fix bug in log span by @kvinwang
- Make all fields public by @near-bookrock
- Make tcb_info public by @near-bookrock

### Fixed
- Clippy by @Leechael
- Abi in factory method is incorrect. by @Leechael
- Set ensure_ascii=False when generated compose-hash by @Leechael
- Compatible with custom kms-url and gateway-url by @Leechael

## New Contributors
* @near-bookrock made their first contribution
## [0.5.1] - 2025-05-29

### Added
- Support for enforce key provider id in compose by @kvinwang
- Add deepwiki badge by @h4x3rotab
- Add option to hide tcbinfo from 8090 port by @kvinwang
- Add repobeats analytics by @h4x3rotab

### Changed
- Merge branch 'configid' by @kvinwang in [#190](https://github.com/Dstack-TEE/dstack/pull/190)
- Support for bind key provider by @kvinwang
- Set compose hash to mr_config_id by @kvinwang
- Validate compose_hash according to configid by @kvinwang
- Merge pull request #191 from Dstack-TEE/rm-mr-kp by @kvinwang in [#191](https://github.com/Dstack-TEE/dstack/pull/191)
- Fix typo by @kvinwang
- Merge pull request #187 from Dstack-TEE/kms-clear-cache by @kvinwang in [#187](https://github.com/Dstack-TEE/dstack/pull/187)
- Minor rename by @kvinwang
- Add ensure_admin by @kvinwang
- Add RPC to clear image cache by @kvinwang
- Update to v0.5.1 in README by @kvinwang
- Merge branch 'up-md' by @kvinwang in [#189](https://github.com/Dstack-TEE/dstack/pull/189)
- Update build steps in README by @kvinwang
- Update build steps in README by @kvinwang
- Merge pull request #188 from Dstack-TEE/readme by @h4x3rotab in [#188](https://github.com/Dstack-TEE/dstack/pull/188)
- Merge pull request #186 from Dstack-TEE/rpc-req-id by @kvinwang in [#186](https://github.com/Dstack-TEE/dstack/pull/186)
- Add request id by @kvinwang
- Merge pull request #180 from Dstack-TEE/gw-app-auth by @kvinwang in [#180](https://github.com/Dstack-TEE/dstack/pull/180)
- Add LAUNCH TOKEN by @kvinwang
- Add auth API by @kvinwang
- Merge pull request #183 from Dstack-TEE/md-custom-domain by @kvinwang in [#183](https://github.com/Dstack-TEE/dstack/pull/183)
- Update Custom Domain in README by @kvinwang
- Merge pull request #184 from Dstack-TEE/public-tcbinfo by @kvinwang in [#184](https://github.com/Dstack-TEE/dstack/pull/184)
- Merge pull request #185 from Dstack-TEE/readme by @h4x3rotab in [#185](https://github.com/Dstack-TEE/dstack/pull/185)
- Merge pull request #178 from Dstack-TEE/metrics by @Leechael in [#178](https://github.com/Dstack-TEE/dstack/pull/178)
- Add prometheus metrics API by @kvinwang
- Merge pull request #176 from Dstack-TEE/fix-subvar by @kvinwang in [#176](https://github.com/Dstack-TEE/dstack/pull/176)
- More for the rename by @kvinwang
- Rename mr_image to os_image_hash by @kvinwang
- Update deployment doc by @kvinwang
- Update kms compose file by @kvinwang
- Fix mr_image verification issues by @kvinwang
- Minor rename by @kvinwang
- Cargo fmt by @kvinwang
- Support for the new mr_image model by @kvinwang
- Add mr_image in sys-config.json by @kvinwang
- Update CI config by @kvinwang
- Bump versio to 0.5.1 by @kvinwang
- Auto setulimit by @kvinwang
- Remove dep on openssl by @kvinwang in [#174](https://github.com/Dstack-TEE/dstack/pull/174)

### Fixed
- Missed subvar in deploy-to-vmm.sh script by @Leechael

### Removed
- Remove the unused mr_key_provider by @kvinwang

## [0.5.0] - 2025-05-15

### Added
- Add extend_rtmr3 in tdx-attest by @kvinwang
- Support verity based rootfs by @kvinwang
- Adds build-able TlsKeyConfig by @tuddman
- Add rust client for dstack by @Created-for-a-purpose
- Add extend_rtmr3 in tdx-attest by @kvinwang
- Add inspect API for kms/auth-api by @Leechael
- Added requirements.txt by @Leechael

### Changed
- Fix update compose file by @kvinwang
- Fix mount path by @kvinwang
- Update rust in tproxy docker image to 1.86 by @kvinwang
- Merge pull request #173 from Dstack-TEE/sodiumbox by @kvinwang in [#173](https://github.com/Dstack-TEE/dstack/pull/173)
- Implement sodiumbox by @kvinwang
- Better layout for upgrade pannel by @kvinwang
- Merge pull request #171 from Dstack-TEE/dev-0.5.0 by @kvinwang in [#171](https://github.com/Dstack-TEE/dstack/pull/171)
- Cargo fmt by @kvinwang
- Add venv.sh by @kvinwang
- Upgraded test kms contract by @kvinwang
- Auto update certs on start by @kvinwang
- Rm gpus section when no GPUs by @kvinwang
- Mount overlayfs on /home/root by @kvinwang
- Allow null gpu config by @kvinwang
- Fix clippy by @kvinwang
- Use 0.5.0 base image by @kvinwang
- Allow non-zero mr_config_id by @kvinwang
- Add tproxy_app_id for compatibility by @kvinwang
- Merge remote-tracking branch 'ds/master' into dev-0.5.0 by @kvinwang
- Better layout for Features by @kvinwang
- Fix gpu config issues by @kvinwang
- New gpu config format by @kvinwang
- Load tdx-guest.ko in prepare.sh by @kvinwang
- Fix invalid config in dstack-prepare.service by @kvinwang
- Run dstack-prepare service after chronyd by @kvinwang
- Use ZFS for data partition by @kvinwang in [#159](https://github.com/Dstack-TEE/dstack/pull/159)
- Optional secure time by @kvinwang
- Use extend_rtmr3 from tdx-attest by @kvinwang
- Rename tdxctl to dstack-util by @kvinwang
- Bump version to 0.5.0 by @kvinwang
- Merge pull request #170 from Dstack-TEE/rust-1.86 by @kvinwang in [#170](https://github.com/Dstack-TEE/dstack/pull/170)
- Use rust 1.86 by @kvinwang
- Merge pull request #169 from Dstack-TEE/fix-rust-sdk by @kvinwang in [#169](https://github.com/Dstack-TEE/dstack/pull/169)
- Fix incorrect args in rust-sdk by @kvinwang
- Merge pull request #161 from RizeLabs/feat/dstack-sdk-rust by @kvinwang in [#161](https://github.com/Dstack-TEE/dstack/pull/161)
- Merge pull request #6 from tuddman/rust-sdk-addendum-4 by @nlok5923
- Merge pull request #5 from tuddman/rust-sdk-addendum-3 by @nlok5923
- Merge pull request #4 from tuddman/rust-sdk-addendum-2 by @nlok5923
- Merge pull request #3 from tuddman/rust-sdk-addendum by @nlok5923
- Replace evidence-api with dcap-qvl by @Created-for-a-purpose
- Replace ethers with alloy by @Created-for-a-purpose
- Crate renaming + add readme by @nlok5923
- Merge pull request #1 from Created-for-a-purpose/dstack-sdk-rust by @nlok5923
- Minor cleanup by @Created-for-a-purpose
- Merge pull request #168 from Dstack-TEE/rust-1.86 by @kvinwang in [#168](https://github.com/Dstack-TEE/dstack/pull/168)
- Update Rust in CI to 1.86 by @kvinwang
- Merge pull request #165 from Dstack-TEE/fix-upgrade-btn by @kvinwang in [#165](https://github.com/Dstack-TEE/dstack/pull/165)
- Fix disappeared [Upgrade] button by @kvinwang
- Merge pull request #164 from Dstack-TEE/agent-start-order by @kvinwang in [#164](https://github.com/Dstack-TEE/dstack/pull/164)
- Ensure agent starts before docker by @kvinwang
- Merge pull request #166 from Dstack-TEE/rm-command by @kvinwang in [#166](https://github.com/Dstack-TEE/dstack/pull/166)
- Remove command from the api by @kvinwang
- Merge pull request #160 from Dstack-TEE/api-extend-rtmr3 by @h4x3rotab in [#160](https://github.com/Dstack-TEE/dstack/pull/160)
- Add API EmitEvent by @kvinwang
- Add API EmitEvent by @kvinwang
- Optimize vmm firewall rules by @kvinwang
- Merge pull request #156 from Dstack-TEE/fix-phala-cloud-integration by @Leechael in [#156](https://github.com/Dstack-TEE/dstack/pull/156)
- Gateway app: Optional turning on sync mode by @kvinwang
- Fmt(tdxctl) by @Leechael
- Merge pull request #155 from Dstack-TEE/docs by @h4x3rotab in [#155](https://github.com/Dstack-TEE/dstack/pull/155)
- Update docs by @h4x3rotab
- Merge pull request #154 from Dstack-TEE/app-deploy by @h4x3rotab in [#154](https://github.com/Dstack-TEE/dstack/pull/154)
- [doc] Add app deployment section in deployment.md by @kvinwang

### Fixed
- Ordering and unnecessary import by @tuddman
- Suggested changes by @tuddman
- Fixes PR feedback by @tuddman
- Allowed_app_id comparation for gateway should be case insensitive. by @Leechael
- Deploy scripts. by @Leechael
- Tappd.sock has been rename to dstack.sock by @Leechael
- Use up-to-date package name in docker-compose.yml by @Leechael
- Typechain-types by @Leechael

### Removed
- Remove sodiumoxide from Cargo.toml by @kvinwang

## New Contributors
* @nlok5923 made their first contribution
* @tuddman made their first contribution
* @Created-for-a-purpose made their first contribution
## [0.4.2] - 2025-04-18

### Added
- Support https for prpc client by @kvinwang
- Add client agent API docs by @kvinwang
- Add signature verification in go tests by @kvinwang
- Add back the previous go sdk implementation by @kvinwang
- Add dstack simulator config by @kvinwang
- Add a note on how to access info about Dstack by @HashWarlock
- Add unknown-2035.json by @kvinwang
- Add mr_system by @kvinwang
- Add info API. by @Leechael
- Add ethereum Account transform. by @Leechael
- Add optional dependencies solders & keypair generate support by @Leechael
- Add encryptEnvVars by @Leechael
- Add docs/deployment.md by @kvinwang
- Added view stderr in teepod's builtin console by @Leechael
- Add note about how to view stderr by @Leechael
- Add tproxy setup guide & faq by @Leechael
- Add script to deploy kms to teepod by @kvinwang
- Support ACME_STAGING for the docker by @kvinwang
- Add --build to docker compose by @kvinwang
- Add dbg log by @kvinwang
- Add example code by @kvinwang
- Add Attestation doc by @kvinwang

### Changed
- V0.4.2 by @kvinwang in [#153](https://github.com/Dstack-TEE/dstack/pull/153)
- Merge pull request #152 from Dstack-TEE/fix-status by @kvinwang in [#152](https://github.com/Dstack-TEE/dstack/pull/152)
- Fix status display after CVM updated by @kvinwang
- Merge pull request #149 from Dstack-TEE/pccs_url by @kvinwang in [#149](https://github.com/Dstack-TEE/dstack/pull/149)
- Read pccs_url from env var by @kvinwang
- Merge pull request #150 from Dstack-TEE/prpc-client-https by @kvinwang in [#150](https://github.com/Dstack-TEE/dstack/pull/150)
- Merge pull request #151 from Dstack-TEE/api-doc by @kvinwang in [#151](https://github.com/Dstack-TEE/dstack/pull/151)
- Better config fallback for tproxy_enabled by @kvinwang
- Don't include compose file in brief mode by @kvinwang
- Merge pull request #148 from Dstack-TEE/rename-tapp by @kvinwang in [#148](https://github.com/Dstack-TEE/dstack/pull/148)
- Cargo fmt by @kvinwang
- Rename tapp to app or /dstack by @kvinwang
- Unify dstack agent address getter by @kvinwang
- Rename run_as_tapp to run_in_dstack by @kvinwang
- Rename _tapp-address to _dstack-app-address by @kvinwang
- Fix default agent_port and gateway_urls alias by @kvinwang
- Merge pull request #146 from Dstack-TEE/auto-restart by @kvinwang in [#146](https://github.com/Dstack-TEE/dstack/pull/146)
- Auto restart exited VMs by @kvinwang
- Merge pull request #147 from Dstack-TEE/error-on-wrong-contract by @kvinwang in [#147](https://github.com/Dstack-TEE/dstack/pull/147)
- Kms script: Throw error if app auth not found by @kvinwang
- Merge pull request #145 from Dstack-TEE/cross-tdx-attest by @kvinwang in [#145](https://github.com/Dstack-TEE/dstack/pull/145)
- Make tdx-attest compile on non-linux by @kvinwang
- Merge pull request #144 from Dstack-TEE/rename-sdk by @kvinwang in [#144](https://github.com/Dstack-TEE/dstack/pull/144)
- Js sdk: Warn for  simulator endpoint by @kvinwang
- Refactor python SDK by @kvinwang
- Refactor js sdk by @kvinwang
- Refactor go sdk by @kvinwang
- Merge pull request #142 from Dstack-TEE/renaming by @kvinwang in [#142](https://github.com/Dstack-TEE/dstack/pull/142)
- Merge pull request #143 from Dstack-TEE/simulator by @kvinwang in [#143](https://github.com/Dstack-TEE/dstack/pull/143)
- Use app key to sign the derived key by @kvinwang
- Rename more tappd in comments to guest agent by @kvinwang
- Always generate random tls key by @kvinwang
- One more rename by @kvinwang
- Rename get_eth_key to get_key by @kvinwang
- API backward compatibility for vmm and gw by @kvinwang
- Set mime application/json by @kvinwang
- Rename kms to dstack-kms by @kvinwang
- Rename teepod to dstack-vmm by @kvinwang
- Rename tproxy to dstack-gateway by @kvinwang
- Different handler for v0 and latest by @kvinwang
- Fix service name emittion by @kvinwang
- Add report_data in GetQuote response by @kvinwang
- Rename tappd to dstack-guest-agent by @kvinwang
- Fix file existance check by @kvinwang
- Update safe-write to 0.1.2 by @kvinwang
- Merge pull request #140 from Dstack-TEE/tappd-health by @kvinwang in [#140](https://github.com/Dstack-TEE/dstack/pull/140)
- Don't reuse connections in healthy check client by @kvinwang
- Persistent iptalbes rules by @kvinwang
- Merge pull request #139 from Dstack-TEE/teepod-compat by @kvinwang in [#139](https://github.com/Dstack-TEE/dstack/pull/139)
- Compatible older images by @kvinwang
- Merge pull request #138 from HashWarlock/patch-1 by @h4x3rotab in [#138](https://github.com/Dstack-TEE/dstack/pull/138)
- Merge pull request #137 from Dstack-TEE/gpu-include by @kvinwang in [#137](https://github.com/Dstack-TEE/dstack/pull/137)
- Add gpu whitelist by @kvinwang
- Merge pull request #135 from Dstack-TEE/mr-kms by @kvinwang in [#135](https://github.com/Dstack-TEE/dstack/pull/135)
- Add mr-kms to RTMR3 by @kvinwang
- Merge pull request #134 from Dstack-TEE/teepod-ui-opt by @kvinwang in [#134](https://github.com/Dstack-TEE/dstack/pull/134)
- Auto close dropdown by @kvinwang
- Store page size to localStorage by @kvinwang
- More efficient pagination by @kvinwang
- Add pagination/search and optimize net traffic by @kvinwang
- Support for updating port mapping by @kvinwang
- Merge pull request #133 from Dstack-TEE/cvm-fw by @kvinwang in [#133](https://github.com/Dstack-TEE/dstack/pull/133)
- Add script setting the user net firewall by @kvinwang
- Update deployment.md by @kvinwang
- Validate TCB attributes by @kvinwang
- Default memory size to 2048 by @kvinwang
- Show compose hash in the UI by @kvinwang
- Print watchdog error detail by @kvinwang
- Default max_disk_size to 500GB by @kvinwang
- Merge pull request #132 from Dstack-TEE/vec-reserved-net by @kvinwang in [#132](https://github.com/Dstack-TEE/dstack/pull/132)
- Turns reserved-net into an array by @kvinwang
- Fix used slots detect by @kvinwang
- Update unknown-2035.json by @kvinwang
- Release GPU for exited instances by @kvinwang
- Merge pull request #131 from Dstack-TEE/kms-tcb by @kvinwang in [#131](https://github.com/Dstack-TEE/dstack/pull/131)
- Reject to send keys to outdated TCB nodes by @kvinwang
- Add tcbStatus and advisoryIds to BootInfo by @kvinwang
- Update unknown-2035.json by @kvinwang
- Fix missing mrImage in BootInfo by @kvinwang
- V0.4.1 by @kvinwang
- Merge pull request #130 from Dstack-TEE/refactor-contracts by @kvinwang in [#130](https://github.com/Dstack-TEE/dstack/pull/130)
- Refactor KMS contracts to support the new MRs by @kvinwang
- Add device control by @kvinwang
- Merge pull request #128 from Dstack-TEE/det-rtmr3 by @kvinwang in [#128](https://github.com/Dstack-TEE/dstack/pull/128)
- Teepod ui: no_instance_id if no tproxy by @kvinwang
- Rename fn by @kvinwang
- Support for --no-instance-id by @kvinwang
- Optional instance-id by @kvinwang
- Merge pull request #129 from Dstack-TEE/up-deps by @kvinwang in [#129](https://github.com/Dstack-TEE/dstack/pull/129)
- Update dependencies by @kvinwang
- Merge pull request #110 from Dstack-TEE/sdk-updates by @Leechael in [#110](https://github.com/Dstack-TEE/dstack/pull/110)
- Doc update & release. by @Leechael
- Bump py sdk to 0.1.6 & js sdk to 0.1.11 by @Leechael
- Info API & update docs. by @Leechael
- Udpate sdk docs. by @Leechael
- V0.1.10 by @Leechael
- V0.1.8 by @Leechael
- Helper function for solana Keypair by @Leechael
- Update README.md by @Leechael
- TappdInfo API. by @Leechael
- Merge pull request #127 from Dstack-TEE/teepod-gpu by @kvinwang in [#127](https://github.com/Dstack-TEE/dstack/pull/127)
- Cargo fmt by @kvinwang
- Show slot or product_id for associated device by @kvinwang
- Refresh gpus status while opening deploy panel by @kvinwang
- Filter started vm while restore devices by @kvinwang
- Also release devices after shutdown by @kvinwang
- Auto start vm after created by @kvinwang
- Store allocated device id to instance state by @kvinwang
- Add pin-numa and hugepages by @kvinwang
- Add slot in gpu list by @kvinwang
- Support to start CVM with GPUs by @kvinwang
- Merge pull request #126 from Dstack-TEE/teepod-foreground by @kvinwang in [#126](https://github.com/Dstack-TEE/dstack/pull/126)
- Support for non-detached supervisor by @kvinwang
- Add #[serde(default)] by @kvinwang
- Fix compilation error by @kvinwang
- Add secret pubkey verification by @kvinwang
- Fix pubkey in GetMeta by @kvinwang
- Merge pull request #124 from Dstack-TEE/docs-deployment by @kvinwang in [#124](https://github.com/Dstack-TEE/dstack/pull/124)
- Merge pull request #123 from Dstack-TEE/docs by @kvinwang in [#123](https://github.com/Dstack-TEE/dstack/pull/123)
- Merge branch 'deploy-script' by @kvinwang
- Merge pull request #122 from Dstack-TEE/deploy-script by @kvinwang in [#122](https://github.com/Dstack-TEE/dstack/pull/122)
- Update contracts DB by @kvinwang
- Kms cli: Remove salt from app:deploy by @kvinwang
- Add update-env by @kvinwang
- Better deployment script by @kvinwang
- Support for UDS by @kvinwang
- Refactor kms deployment script by @kvinwang
- Add nextAppId by @kvinwang
- Merge pull request #121 from Dstack-TEE/set-caa by @kvinwang in [#121](https://github.com/Dstack-TEE/dstack/pull/121)
- Recreate acme account if the stored url doesn't matches by @kvinwang
- Add rpc set CAA by @kvinwang
- Support allowed_envs by @kvinwang
- Show mrs after got key if the provider is not KMS by @kvinwang
- Don't compile contracts in docker by @kvinwang
- Use lkp for kms by @kvinwang
- Merge pull request #120 from Dstack-TEE/kp-dockerfile by @kvinwang in [#120](https://github.com/Dstack-TEE/dstack/pull/120)
- Refactor key-provider docker files by @kvinwang
- Update hardhat config by @kvinwang
- Merge pull request #119 from Dstack-TEE/sign-pubkey by @kvinwang in [#119](https://github.com/Dstack-TEE/dstack/pull/119)
- Sign env encrypt pubkey by @kvinwang
- Merge pull request #118 from Dstack-TEE/env-whitelist by @kvinwang in [#118](https://github.com/Dstack-TEE/dstack/pull/118)
- Only allow wihtelisted envs by @kvinwang
- Merge pull request #117 from Dstack-TEE/refactor-shared by @kvinwang in [#117](https://github.com/Dstack-TEE/dstack/pull/117)
- Fix unit tests by @kvinwang
- Only allow wihtelisted envs by @kvinwang
- Refactor host shared files by @kvinwang
- Merge pull request #116 from Dstack-TEE/multiple-urls by @kvinwang in [#116](https://github.com/Dstack-TEE/dstack/pull/116)
- Support for multiple kms and tproxy URLs as fallback by @kvinwang
- Merge pull request #111 from Dstack-TEE/tproxy-p2p by @kvinwang in [#111](https://github.com/Dstack-TEE/dstack/pull/111)
- Degrade some logs to debug level by @kvinwang
- Fix bad wg config by @kvinwang
- Event channel buffer size=1 by @kvinwang
- Switch to use wg pubkey as internal map key by @kvinwang
- Dedup nodes when updating by @kvinwang
- Broadcast sync when CVM registered by @kvinwang
- Add broadcast syncing by @kvinwang
- Always sync self config to node list by @kvinwang
- Recycle staled nodes by @kvinwang
- Move dashboard to admin port by @kvinwang
- Avoid using unsafe port by @kvinwang
- Cert renew timeout 5mins by @kvinwang
- Fix NODE_URL in deploy script by @kvinwang
- Fix host_address parsing by @kvinwang
- Print unsettled challenges by @kvinwang
- Add SUBNET_INDEX in compose file by @kvinwang
- Refactor deploy script by @kvinwang
- Allow multiple tproxy appid by @kvinwang
- Support for config subnet index by @kvinwang
- Exclude broadcast ip by @kvinwang
- Add wg info in net info rpc by @kvinwang
- Show number of connections for cvm by @kvinwang
- Implement new tproxy reg protocol by @kvinwang
- Send all wg servers to client by @kvinwang
- Refactor the config file by @kvinwang
- Fix nodes update by @kvinwang
- Refacto certbot task creation by @kvinwang
- Don't abort on state loading failure by @kvinwang
- Remove app cert from dashboard by @kvinwang
- Add upgrading flag file by @kvinwang
- Better instance-id handling by @kvinwang
- Add connections counter by @kvinwang
- Add proxy nodes info in dashboard by @kvinwang
- Implement sync client by @kvinwang
- Rename tls_domain to rpc_domain by @kvinwang
- Add API update_state by @kvinwang
- Fix dashboard layout by @kvinwang
- Support for multiple servers in the protocol by @kvinwang
- Merge pull request #107 from Dstack-TEE/tproxy-dev by @kvinwang in [#107](https://github.com/Dstack-TEE/dstack/pull/107)
- Add USE_HEAD option by @kvinwang
- Update compose rev by @kvinwang
- User letsencrypt prod api by @kvinwang
- Refine deploy script by @kvinwang
- Add teepod-cli.py by @kvinwang
- Add host_address in portmap RPC by @kvinwang
- Support for localhost by @kvinwang
- Enable certbot by @kvinwang
- Better log by @kvinwang
- Built-in certbot by @kvinwang
- Tune tproxy config by @kvinwang
- Remove debug log by @kvinwang
- Fix default rocket config by @kvinwang
- Add renew hook by @kvinwang
- Add admin RPC by @kvinwang
- Wip by @kvinwang
- Add tappd client by @kvinwang
- Add tapp for tproxy by @kvinwang
- Merge pull request #91 from Dstack-TEE/kms-onchain by @kvinwang in [#91](https://github.com/Dstack-TEE/dstack/pull/91)
- Minor rename by @kvinwang
- Fix unittests by @kvinwang
- Adjust the deployment scripts by @kvinwang
- Support Upgrade for AppAuth by @kvinwang
- Add proxy deployment script by @kvinwang
- Implement OwnableUpgradable by @kvinwang
- Add fn initialize by @kvinwang
- Append some RPC description by @kvinwang
- RPC Comment by @kvinwang
- Minor rename by @kvinwang
- Refined key derivation by @kvinwang
- Update README.md by @kvinwang
- Merge pull request #99 from Dstack-TEE/attestation-doc by @kvinwang in [#99](https://github.com/Dstack-TEE/dstack/pull/99)
- Merge pull request #98 from 0xshawn/key-provider-enhancement by @kvinwang in [#98](https://github.com/Dstack-TEE/dstack/pull/98)
- Make docker restart always and run as daemon by @0xshawn

### Fixed
- Fix sig verification by @kvinwang
- Parse failed on tcb_info by @Leechael
- Test case for solana. by @Leechael
- ToKeypair failed by @Leechael
- Fix typo in doc. by @Leechael
- Fix js test case. by @Leechael
- Fixed image url by @Leechael

### Removed
- Remove examples by @kvinwang
- Remove service namespace from the RPC by @kvinwang
- Remove /etc in compose file by @kvinwang

## New Contributors
* @HashWarlock made their first contribution
* @0xshawn made their first contribution
## [dev-v0.4.0.0] - 2025-01-17

### Added
- Add kms compose-dev.yaml by @kvinwang
- Add eventlog in KmsInfo by @kvinwang
- Add event digest validation in event logs replay by @kvinwang
- Add kms/README.md by @kvinwang
- Add transfer ownership to AppAuth.sol by @kvinwang
- Add demo cert in tappd by @kvinwang
- Add random seed for DeriveKey by @kvinwang
- Support for escape ansi color for docker logs by @kvinwang
- Add kms tapp by @kvinwang
- Add workaround for the network issue of the keyprovider by @kvinwang
- Add ci for next branch by @kvinwang
- Support for local key provider by @kvinwang
- Add key-provider build files by @kvinwang
- Add example of using prelaunch script by @kvinwang
- Add apparmor_restrict_unprivileged_userns troubleshooting. by @PierreLeGuen

### Changed
- Use intermediate cert to sign app certs by @kvinwang
- Merge remote-tracking branch 'master' into kms-onchain by @kvinwang
- Update kms/tapp/compose-dev.yaml by @kvinwang
- Rename mr_enclave to mr_aggregated by @kvinwang
- Update dependency versions by @kvinwang
- Validate kms cert by @kvinwang
- Fix cargo clippy by @kvinwang
- Update contract address by @kvinwang
- Add function to set quote and eventlog by @kvinwang
- Store bootstrap info on disk by @kvinwang
- Fix ts error in unittest by @kvinwang
- Show deploy tx hash by @kvinwang
- Update hardhat config by @kvinwang
- Add eventlog in bootstrap result by @kvinwang
- Default to 50 lines of log by @kvinwang
- Show tx hash by @kvinwang
- Better mrs display in the log by @kvinwang
- Fix response data schema by @kvinwang
- Hide Upgrade button for local instances by @kvinwang
- Add tasks by @kvinwang
- Use string as type of tproxyAppId by @kvinwang
- Auto apply certs from tappd by @kvinwang
- Add optional app_id set in UI by @kvinwang
- No default pccs_url by @kvinwang
- Add option tls_no_check_hostname by @kvinwang
- Better auto cert gen for kms & tproxy by @kvinwang
- Update typechain types by @kvinwang
- Update contract deployment script by @kvinwang
- Add api get_root_ca by @kvinwang
- Fix potential start failure by @kvinwang
- Update README.md by @kvinwang
- Update kms app compose by @kvinwang
- Update README by @kvinwang
- Cargo fmt by @kvinwang
- Layout adjustment for README by @kvinwang
- Fix cargo clippy and warnings by @kvinwang
- Remove a debug print by @kvinwang
- Print error log to console by @kvinwang
- Update .gitignore by @kvinwang
- Remove certs copying by @kvinwang
- Support for auto-bootstrap by @kvinwang
- Auto generate certs for dev by @kvinwang
- Fix cert issue in tproxy setup by @kvinwang
- Extract cert-client to seperate crate by @kvinwang
- Max cert chain len = 2 by @kvinwang
- Wip by @kvinwang
- Fix cert chain in derived key by @kvinwang
- Root-ca default filename by @kvinwang
- Write full certchain in cert by @kvinwang
- No short arg for certgen by @kvinwang
- Providing trusted tproxy id by @kvinwang
- Use mr-kp instead of kp-info to calc mr_enclave by @kvinwang
- Print key provider MR by @kvinwang
- Default kms port 8000 by @kvinwang
- Change default onboard port by @kvinwang
- Consistent appid by @kvinwang
- Optimize onboard UI by @kvinwang
- Fix 0x prefix when checking App authority by @kvinwang
- Better error report by @kvinwang
- Fix boot auth url path by @kvinwang
- Update kms config by @kvinwang
- Fix minor issues by @kvinwang
- Fix rootfs_hash parsing in tdxctl by @kvinwang
- Fix hardhat typechain error by @kvinwang
- Display compose hash by @kvinwang
- Kms contracts: Remove appController method by @kvinwang
- Refactor the contracts by @kvinwang
- Update kms Config by @kvinwang
- Tested by @kvinwang
- Auth-eth in ts by @kvinwang
- Add test for contract by @kvinwang
- Derive k256 keys by @kvinwang
- Onboard by @kvinwang
- Add more fields in AppInfo by @kvinwang
- Add ecdsa key provision by @kvinwang
- Support for webhook by @kvinwang
- Put rootfs_hash to kernel args by @kvinwang
- Update Cargo.lock by @kvinwang
- Merge remote-tracking branch 'ds/master' into next by @kvinwang
- Don't redirect stderr to /dev/null by @kvinwang
- Merge pull request #87 from Dstack-TEE/kp-compose by @kvinwang in [#87](https://github.com/Dstack-TEE/dstack/pull/87)
- Update .gitignore by @kvinwang
- Merge pull request #81 from Dstack-TEE/key-provider by @kvinwang in [#81](https://github.com/Dstack-TEE/dstack/pull/81)
- Add device-id in RTMR3 by @kvinwang
- KMS key provider takes precedence by @kvinwang
- Merge pull request #112 from AndrewMohawk/patch-1 by @kvinwang in [#112](https://github.com/Dstack-TEE/dstack/pull/112)
- Update README.md by @AndrewMohawk
- Merge pull request #105 from Dstack-TEE/prune-images by @kvinwang in [#105](https://github.com/Dstack-TEE/dstack/pull/105)
- Pruning unused images by @kvinwang
- Merge pull request #100 from Dstack-TEE/prelaunch-demo by @kvinwang in [#100](https://github.com/Dstack-TEE/dstack/pull/100)
- Merge pull request #106 from Dstack-TEE/fix-clippy by @kvinwang in [#106](https://github.com/Dstack-TEE/dstack/pull/106)
- Fix cargo clippy errors by @kvinwang
- Merge pull request #104 from Dstack-TEE/disk-req by @kvinwang in [#104](https://github.com/Dstack-TEE/dstack/pull/104)
- Add RAM and disk requirement by @kvinwang
- Update prerequisite dependencies by @nanometerzhu
- Merge pull request #95 from Dstack-TEE/remove-orphans by @kvinwang in [#95](https://github.com/Dstack-TEE/dstack/pull/95)
- Implement tdxctl remove-orphans by @kvinwang
- Merge pull request #94 from Dstack-TEE/pre_launch_script by @kvinwang in [#94](https://github.com/Dstack-TEE/dstack/pull/94)
- Add pre_launch_script in app-compose by @kvinwang
- Merge pull request #90 from PierreLeGuen/master by @kvinwang in [#90](https://github.com/Dstack-TEE/dstack/pull/90)

### Removed
- Remove mr ca-cert-hash by @kvinwang

## New Contributors
* @AndrewMohawk made their first contribution
* @PierreLeGuen made their first contribution
## [0.3.4] - 2025-01-04

### Changed
- Update Cargo.lock by @nanometerzhu
- Bump version to v0.3.4 by @nanometerzhu

## [0.3.4-beta] - 2025-01-02

### Changed
- No default not_before by @kvinwang
- Don't redirect stderr to /dev/null by @kvinwang
- Update .gitignore by @kvinwang
- Merge pull request #86 from Dstack-TEE/oom-protect by @kvinwang in [#86](https://github.com/Dstack-TEE/dstack/pull/86)
- Prevent tappd from be killed by OOM-killer by @kvinwang
- Merge pull request #85 from Dstack-TEE/fix-tproxy-conn by @Leechael in [#85](https://github.com/Dstack-TEE/dstack/pull/85)
- Fix bug in connection choosing by @kvinwang
- Merge pull request #84 from Dstack-TEE/readme by @h4x3rotab in [#84](https://github.com/Dstack-TEE/dstack/pull/84)
- Improve readme, address both code contrib and community by @h4x3rotab
- Fix a warning by @kvinwang
- Merge pull request #83 from Dstack-TEE/json-prpc by @kvinwang in [#83](https://github.com/Dstack-TEE/dstack/pull/83)
- Choose json codec in prpc clients by @kvinwang
- Move docker-daemon.json to meta repo by @kvinwang
- Merge pull request #82 from Dstack-TEE/safe-remove-orphans by @kvinwang in [#82](https://github.com/Dstack-TEE/dstack/pull/82)
- A better way to remove orphans by @kvinwang
- Merge pull request #46 from Dstack-TEE/feat-get-meta-api by @Leechael in [#46](https://github.com/Dstack-TEE/dstack/pull/46)
- Inspect public_logs and public_sysinfo option in Worker.Info by @Leechael
- Format by @Leechael
- Rename 'id' to 'instance_id' to avoid potential confusion by @Leechael
- Add GetMeta API for heartbeat. by @Leechael
- Add GetMeta API for heartbeat. by @Leechael
- Add GetMeta API for heartbeat. by @Leechael
- Merge pull request #80 from Dstack-TEE/tboot-no-shutdown by @kvinwang in [#80](https://github.com/Dstack-TEE/dstack/pull/80)
- Don't shutdown when tboot.sh fail by @kvinwang
- Merge pull request #79 from Dstack-TEE/remove-orphans by @kvinwang in [#79](https://github.com/Dstack-TEE/dstack/pull/79)
- Add --remove-orphans to docker compose up by @kvinwang
- Correct check for kmsEnabled in secrets reset by @kvinwang
- Merge pull request #78 from Dstack-TEE/wdg-tappd by @kvinwang in [#78](https://github.com/Dstack-TEE/dstack/pull/78)
- No hardcoded port for watchdog by @kvinwang
- Merge pull request #77 from Dstack-TEE/raw-quote by @kvinwang in [#77](https://github.com/Dstack-TEE/dstack/pull/77)
- Add standalone RawQuote API by @kvinwang
- Merge pull request #76 from Dstack-TEE/quote-prefix by @kvinwang in [#76](https://github.com/Dstack-TEE/dstack/pull/76)
- Add `prefix` for TdxQuote API by @kvinwang
- Merge pull request #74 from Dstack-TEE/confirm-rm by @kvinwang in [#74](https://github.com/Dstack-TEE/dstack/pull/74)
- Comfirm on removal by @kvinwang
- Merge pull request #75 from Dstack-TEE/git-ver by @kvinwang in [#75](https://github.com/Dstack-TEE/dstack/pull/75)
- Add git rev in Version rpc by @kvinwang
- Merge pull request #72 from Dstack-TEE/prpc-query-params by @kvinwang in [#72](https://github.com/Dstack-TEE/dstack/pull/72)
- Eliminates prpc routes file by @kvinwang
- Make the ra_rpc more easier to use by @kvinwang
- Support for reading args from url query by @kvinwang
- Merge pull request #73 from Dstack-TEE/e2fsck-no-reboot by @kvinwang in [#73](https://github.com/Dstack-TEE/dstack/pull/73)
- Don'nt reboot if the e2fsck corrected the fs errors by @kvinwang
- Better logs by @kvinwang
- Show compose file in tcb info by @kvinwang
- Display app name by @kvinwang
- Extract config loading logic to crate load_config by @kvinwang
- Add qmp sock by @kvinwang
- Better status display by @kvinwang

### Fixed
- Fix rev display by @kvinwang

## [0.3.3] - 2024-12-19

### Added
- Add service wg-checker by @kvinwang
- Support for upgrade image by @kvinwang
- Support for disk resizing by @kvinwang
- Add log config by @kvinwang
- Add default docker daemon config by @kvinwang
- Support for boot progress report by @kvinwang
- Add endpoint to ra-rpc server-side by @kvinwang
- Add crate http-client by @kvinwang
- Add crate host-api by @kvinwang
- Add rocket-vsock-listener by @kvinwang
- Add load file button to reset secret panel by @kvinwang

### Changed
- Make some codes more clear using cmd_lib by @kvinwang in [#71](https://github.com/Dstack-TEE/dstack/pull/71)
- Fix dev image does not upgrade by @kvinwang
- Remove since=1d from default logs url by @kvinwang
- Dstack v0.3.3 by @kvinwang in [#70](https://github.com/Dstack-TEE/dstack/pull/70)
- Merge pull request #69 from Dstack-TEE/kms-up by @kvinwang in [#69](https://github.com/Dstack-TEE/dstack/pull/69)
- Fix clippy by @kvinwang
- Allow upgrade base image by @kvinwang
- Fix first boot failure by @kvinwang
- Show version info on page by @kvinwang
- Fix error in console.html by @kvinwang
- Fix error removing .rootfs_hash in upgrading by @kvinwang
- Fix error in e2fsck by @kvinwang
- Fix error: missing bootstrapped when upgraded from old instance by @kvinwang
- Don't run docker compose pull by @kvinwang
- Merge pull request #68 from Dstack-TEE/wg-fix by @kvinwang in [#68](https://github.com/Dstack-TEE/dstack/pull/68)
- Set iptables to reject arbitray ip to send packets to wg port by @kvinwang
- Merge pull request #55 from Dstack-TEE/tappd-api by @kvinwang in [#55](https://github.com/Dstack-TEE/dstack/pull/55)
- Teepod & tappd: Default logs tail=20 by @kvinwang
- Handle app compose versioning by @kvinwang
- Support for optional logs/sysinfo API by @kvinwang
- Merge pull request #67 from Dstack-TEE/up-img by @kvinwang in [#67](https://github.com/Dstack-TEE/dstack/pull/67)
- Allow upgrade in 'exited' state by @kvinwang
- Sync dynamic config on start vm by @kvinwang
- Merge pull request #66 from Dstack-TEE/resize-disk by @kvinwang in [#66](https://github.com/Dstack-TEE/dstack/pull/66)
- Fix clippy by @kvinwang
- Turnneournald config by @kvinwang
- Web display by @kvinwang
- Only refress netinfo when running by @kvinwang
- Fix watchdog issue by @kvinwang
- Better status display by @kvinwang
- Merge pull request #64 from Dstack-TEE/tappd-wd by @kvinwang in [#64](https://github.com/Dstack-TEE/dstack/pull/64)
- Fix clippy by @kvinwang
- Add systemd watchdog by @kvinwang
- Merge pull request #65 from Dstack-TEE/docker-cfg by @kvinwang in [#65](https://github.com/Dstack-TEE/dstack/pull/65)
- Merge pull request #63 from Dstack-TEE/tappd-vsock by @kvinwang in [#63](https://github.com/Dstack-TEE/dstack/pull/63)
- Fix clippy by @kvinwang
- Adjust buttons layout by @kvinwang
- Reuse the same proto of guest api for teepod and tappd by @kvinwang
- Delegate tappd RPCs by @kvinwang
- Add guest api by @kvinwang
- Merge pull request #62 from Dstack-TEE/teepod-vsock by @kvinwang in [#62](https://github.com/Dstack-TEE/dstack/pull/62)
- Fix clippy by @kvinwang
- Accept boot progress report by @kvinwang
- Add client code in by @kvinwang
- Add prpc support by @kvinwang
- Impl host-api by @kvinwang
- Rename upgraded-app-id to compose-hash by @kvinwang
- Merge pull request #61 from Dstack-TEE/tproxy-url-rule by @kvinwang in [#61](https://github.com/Dstack-TEE/dstack/pull/61)
- The ending `s` in the url must be on the port part by @kvinwang
- Change logs since=1h to 0 by @kvinwang
- Merge pull request #60 from Dstack-TEE/tproxy-multi-connect by @kvinwang in [#60](https://github.com/Dstack-TEE/dstack/pull/60)
- Connect to multiple hosts by @kvinwang
- Fix clippy by @kvinwang
- Update prpc-build to 0.3.6 by @kvinwang
- Merge pull request #59 from Dstack-TEE/fix-app-id-on-reset by @kvinwang in [#59](https://github.com/Dstack-TEE/dstack/pull/59)
- Fix incorrect app-id on reset by @kvinwang
- Better logs filter by @kvinwang in [#58](https://github.com/Dstack-TEE/dstack/pull/58)
- Config for overall timeout for a connection by @kvinwang in [#57](https://github.com/Dstack-TEE/dstack/pull/57)
- Auto set ulimit -n by @kvinwang in [#56](https://github.com/Dstack-TEE/dstack/pull/56)
- Upgrade prpc-build to 0.3.5 by @kvinwang
- Upgrade to prpc-build 0.3.4 by @kvinwang
- Merge pull request #54 from Dstack-TEE/disable-scale-ext by @kvinwang in [#54](https://github.com/Dstack-TEE/dstack/pull/54)
- Disable scale ext for protos by @kvinwang
- Add load from file for secrets by @kvinwang
- Fix clippy by @kvinwang
- Merge pull request #52 from Dstack-TEE/vm-pty by @kvinwang in [#52](https://github.com/Dstack-TEE/dstack/pull/52)
- Open a pty for vm console by @kvinwang
- Merge pull request #51 from Dstack-TEE/cert-sign by @kvinwang in [#51](https://github.com/Dstack-TEE/dstack/pull/51)
- Add subcommand to sign a single cert by @kvinwang
- Use safe-write to store the state by @kvinwang
- Merge pull request #50 from Dstack-TEE/setup-wg by @kvinwang in [#50](https://github.com/Dstack-TEE/dstack/pull/50)
- Auto setup wg interface if not already by @kvinwang
- Merge pull request #49 from Dstack-TEE/fix-sdk-hint by @Leechael in [#49](https://github.com/Dstack-TEE/dstack/pull/49)
- Release js sdk 0.1.7 & python sdk 0.1.5 by @Leechael
- The length hint for raw report data in JS/TS SDK by @Leechael
- The length hint for raw report data in Python SDK by @Leechael
- Merge pull request #47 from Hyodar/feat/go-sdk by @kvinwang in [#47](https://github.com/Dstack-TEE/dstack/pull/47)
- Add package summary and author by @Hyodar
- Mention report data size and padding for raw hashing by @Hyodar
- Avoid unnecessary string operations by @Hyodar
- Add DeriveKeyWithSubject and DeriveKeyWithSubjectAndAltNames by @Hyodar
- Add TdxQuoteWithHashAlgorithm by @Hyodar
- Fix typo by @Hyodar
- Improve report data size check error on raw report by @Hyodar
- Add installation instructions and snippet by @Hyodar
- Add constructor options by @Hyodar
- Mention when altNames is included in the request by @Hyodar
- Avoid extra hex decoding in go SDK by @Hyodar
- Add logger to Tappd client creation in go SDK by @Hyodar
- Use info log instead of warn by @Hyodar
- Add RTMR replay to go SDK by @Hyodar
- Add hash algorithms support to go SDK by @Hyodar
- Add Go SDK README by @Hyodar
- Rename go package to tappd by @Hyodar
- Add Golang SDK by @Hyodar
- Simplify the syntax in Cargo.toml by @kvinwang
- Merge pull request #48 from Dstack-TEE/abspath by @kvinwang in [#48](https://github.com/Dstack-TEE/dstack/pull/48)
- Use path-absolutize instead of canonicalize by @kvinwang
- Merge pull request #45 from Dstack-TEE/sysinfo by @kvinwang in [#45](https://github.com/Dstack-TEE/dstack/pull/45)
- Fix cargo clippy by @kvinwang
- Add API SysInfo by @kvinwang

### Fixed
- Keep js sdk padding behavior consistent to python sdk by @Leechael
- Fix raw hashing test using SHA512 by @Hyodar
- Parse RTMRs manually and remove go-tdx-qpl dependency by @Hyodar
- Move tests to test package by @Hyodar
- Test parsing TDX quotes by @Hyodar
- Add go SDK unit tests by @Hyodar
- Add Go SDK unit tests by @Hyodar

## New Contributors
* @Hyodar made their first contribution
## [0.3.2] - 2024-12-09

### Added
- Add support for deriving an app instance by @kvinwang
- Add test case for reportdata check by @Leechael
- Add cargo test in action by @kvinwang
- Add github action clippy by @kvinwang
- Python SDK: add fn info() by @kvinwang
- Add killswitch contract by @kvinwang
- Add example crypt-kv by @kvinwang

### Changed
- V0.3.2 by @kvinwang in [#44](https://github.com/Dstack-TEE/dstack/pull/44)
- Merge pull request #43 from Dstack-TEE/custom-appid by @kvinwang in [#43](https://github.com/Dstack-TEE/dstack/pull/43)
- Cargo fmt by @kvinwang
- Teepod ui: Support for updating vcpu and memory by @kvinwang
- Support custom app-id by @kvinwang
- Validate the compose file when upgrading by @kvinwang
- Only list loadable images by @kvinwang
- Merge pull request #42 from Dstack-TEE/sdk-test-case-for-reportdata-verification by @Leechael in [#42](https://github.com/Dstack-TEE/dstack/pull/42)
- Fix clippy warnings for latest Rust by @kvinwang
- Fix tests by @kvinwang
- Cargo clippy by @kvinwang
- Cargo fmt by @kvinwang
- Format code by @kvinwang
- Merge pull request #41 from Dstack-TEE/cert-time by @kvinwang in [#41](https://github.com/Dstack-TEE/dstack/pull/41)
- Set the default certificate validity period to 1 year by @kvinwang
- Merge pull request #11 from Dstack-TEE/killswitch by @kvinwang in [#11](https://github.com/Dstack-TEE/dstack/pull/11)
- Update notebook by @kvinwang
- Add client code by @kvinwang
- Allow owner to ban self by @kvinwang
- Add info for internal RPC by @kvinwang
- Merge pull request #10 from Dstack-TEE/crypt-kv by @kvinwang in [#10](https://github.com/Dstack-TEE/dstack/pull/10)
- Add ipynb by @kvinwang
- Reduce directory level by @kvinwang

## [0.3.1] - 2024-12-05

### Added
- Add connect timeout & read first byte timeout for proxy by @Leechael
- Add hash_algorithm support python sdk by @Leechael
- Add VmMonitor.get_vm and VmInfo.to_pb by @Leechael
- Add Teepod.GetInfo & Teepod.ResizeVm by @Leechael
- Add TProxy.GetInfo by @Leechael
- Add supervisor by @kvinwang
- Add git rev to apps by @kvinwang
- Add cargo-check-all.sh by @kvinwang
- Support for docker login and registry mirror by @kvinwang
- Support for encrypted env vars by @kvinwang
- Add doc comment for tdxctl by @kvinwang
- Support for no KMS mode by @kvinwang
- Add tappd python client by @kvinwang
- Support for verify quote with PCCS by @kvinwang
- Add instance ID by @kvinwang
- Support to tls passthrough on common domain by @kvinwang
- Support for App Upgrade by @kvinwang
- Add contributors by @h4x3rotab
- Add troubleshooting by @h4x3rotab
- Add LICENSE by @kvinwang
- Support for dev version of image by @kvinwang
- Support for strip ansi colors by @kvinwang
- Add .cursorrules by @kvinwang
- Add certbot-cli by @kvinwang
- Add cert_bot and tests by @kvinwang
- Add Rust version ct_monitor by @kvinwang
- Add ct_monitor.py by @kvinwang
- Add certbot by @kvinwang
- Add user to libvirt group by @kvinwang
- Add external rpc for tappd by @kvinwang
- Add build script by @kvinwang
- Add list page for tproxy by @kvinwang
- Add --config for commands by @kvinwang
- Add vsock modules by @kvinwang
- Add missing cargo feature by @kvinwang
- Add test-scripts by @kvinwang
- Add tproxy by @kvinwang
- Add README.md by @kvinwang
- Support to install image by @kvinwang
- Add default config dir by @kvinwang
- Add teepod by @kvinwang
- Add tappd/tappd-rpc by @kvinwang
- Add mkguest by @kvinwang
- Add tdx-attest/tdxctl/iohash by @kvinwang
- Add tdx-attest-sys by @kvinwang
- Add kms-rpc,rarpc by @kvinwang
- Add kms by @kvinwang
- Add ratls by @kvinwang

### Changed
- Bump version to 0.3.1 by @kvinwang in [#39](https://github.com/Dstack-TEE/dstack/pull/39)
- Merge pull request #32 from Leechael/feat-tproxy-timeouts by @kvinwang in [#32](https://github.com/Dstack-TEE/dstack/pull/32)
- Fix jupyter notebook not work when the browser using a proxy network by @kvinwang
- More flex timeout config and other refactor by @kvinwang
- Merge pull request #38 from Dstack-TEE/universion by @kvinwang in [#38](https://github.com/Dstack-TEE/dstack/pull/38)
- Extract dependencies to workspace level by @kvinwang
- Use universe version for all Rust crates by @kvinwang
- Merge pull request #36 from Leechael/feat-sdk-and-quote by @kvinwang in [#36](https://github.com/Dstack-TEE/dstack/pull/36)
- Update js sdk by @Leechael
- Update python sdk by @Leechael
- Copy sdk codes from tappd-simulator by @Leechael
- Merge pull request #37 from Dstack-TEE/nanometerzhu-readme-mkisofs by @kvinwang in [#37](https://github.com/Dstack-TEE/dstack/pull/37)
- Mkisofs is also essential by @nanometerzhu
- Add app version header by @kvinwang
- Fix cid already in use by @kvinwang
- Merge pull request #33 from Leechael/feat-apis by @kvinwang in [#33](https://github.com/Dstack-TEE/dstack/pull/33)
- Merge remote-tracking branch 'origin/master' into mrg-master by @kvinwang
- Comment on the resize disk size behavior by @Leechael
- Merge pull request #35 from Dstack-TEE/raw-report-data by @kvinwang in [#35](https://github.com/Dstack-TEE/dstack/pull/35)
- Default to sha512 by @kvinwang
- Support for chosing hash for quote by @kvinwang
- Log by @kvinwang
- Use abspath for supervisor bin by @kvinwang
- Merge pull request #34 from Dstack-TEE/supervisor by @kvinwang in [#34](https://github.com/Dstack-TEE/dstack/pull/34)
- Rm comment by @kvinwang
- Update tests by @kvinwang
- Rename by @kvinwang
- Fix a deadlock by @kvinwang
- Fix the broken default log level by @kvinwang
- Extract process management to a standalone process by @kvinwang
- Add probe based client creation by @kvinwang
- Add client lib by @kvinwang
- Support for redirect log file by @kvinwang
- Expose some process structs by @kvinwang
- Support daemonize self and --pid-file by @kvinwang
- Add config and cmd args by @kvinwang
- Update rocket-apitoken by @kvinwang
- Merge pull request #31 from Dstack-TEE/teepod-auth by @kvinwang in [#31](https://github.com/Dstack-TEE/dstack/pull/31)
- Support for bearer auth by @kvinwang
- Fix Upgrade failure by @kvinwang
- Show qemu log in serial.log by @kvinwang
- Disable buffering for nginx by @kvinwang
- Extract cc-eventlog as a crate by @kvinwang
- Fix reboot issue for no-fde instance by @kvinwang
- Merge pull request #30 from Dstack-TEE/opt-fde by @kvinwang in [#30](https://github.com/Dstack-TEE/dstack/pull/30)
- Support for opt-out disck encryption by @kvinwang
- Merge pull request #29 from Dstack-TEE/docker-login by @kvinwang in [#29](https://github.com/Dstack-TEE/dstack/pull/29)
- Merge pull request #28 from Dstack-TEE/up-rustls by @kvinwang in [#28](https://github.com/Dstack-TEE/dstack/pull/28)
- Update rustls to 0.23.19 by @kvinwang
- Fix console crash if vm files are removed by @kvinwang
- No ca cert if kms is disabled by @kvinwang
- Custom event type by @kvinwang in [#27](https://github.com/Dstack-TEE/dstack/pull/27)
- Show event log in tappd dashboard by @kvinwang
- Define RTMR3 digest format by @kvinwang
- Update dcap-qvl to 0.1.6 by @kvinwang
- Prpc returns non Result by @kvinwang
- Better event log format by @kvinwang
- Merge pull request #26 from Dstack-TEE/tboot-rs by @kvinwang in [#26](https://github.com/Dstack-TEE/dstack/pull/26)
- Fix tproxy crash by @kvinwang
- Minor rename by @kvinwang
- Configurable dir for tboot by @kvinwang
- Use Rust client instead of curl by @kvinwang
- Update prpc to 0.3 by @kvinwang
- Fix qemu net args by @kvinwang
- Fix pubkey update issue after instance reboot by @kvinwang
- Cargo fmt by @kvinwang
- Merge pull request #25 from Dstack-TEE/tboot-rs by @kvinwang in [#25](https://github.com/Dstack-TEE/dstack/pull/25)
- Rewrite tboot.sh in Rust by @kvinwang
- Merge pull request #24 from Dstack-TEE/tproxy-update-pubkey by @kvinwang in [#24](https://github.com/Dstack-TEE/dstack/pull/24)
- Reject register without pubkey by @kvinwang
- Don't allocate new ip for rebooted instance by @kvinwang
- Merge pull request #23 from Dstack-TEE/tproxy-loadbalance by @kvinwang in [#23](https://github.com/Dstack-TEE/dstack/pull/23)
- Load balance by @kvinwang
- Merge pull request #22 from Dstack-TEE/tproxy-persistent by @kvinwang in [#22](https://github.com/Dstack-TEE/dstack/pull/22)
- Show latest handshake by @kvinwang
- Save/Load state by @kvinwang
- Merge pull request #21 from Dstack-TEE/recycle by @kvinwang in [#21](https://github.com/Dstack-TEE/dstack/pull/21)
- Recycle stale instances by @kvinwang
- Merge pull request #19 from Dstack-TEE/custom-net by @kvinwang in [#19](https://github.com/Dstack-TEE/dstack/pull/19)
- Support for custom netdev by @kvinwang
- Merge pull request #18 from Dstack-TEE/sec-env by @kvinwang in [#18](https://github.com/Dstack-TEE/dstack/pull/18)
- Derive for env encrypt key by @kvinwang
- Break on io error by @kvinwang
- Merge pull request #17 from Dstack-TEE/rm-build-sh by @kvinwang in [#17](https://github.com/Dstack-TEE/dstack/pull/17)
- Move build.sh to repo meta-dstack by @kvinwang
- Merge pull request #16 from Dstack-TEE/tailf by @kvinwang in [#16](https://github.com/Dstack-TEE/dstack/pull/16)
- Workaround for client disconnect issue for logs by @kvinwang
- Use tailf instead of linemux for log tailling by @kvinwang
- Move some basefiles from meta-dstack to this repo by @kvinwang
- Bump version to dstack-0.2.0 by @kvinwang
- Merge pull request #15 from Dstack-TEE/teepod-show-detail by @kvinwang in [#15](https://github.com/Dstack-TEE/dstack/pull/15)
- Show vm instance detail information by @kvinwang
- Merge pull request #14 from Dstack-TEE/no-kms by @kvinwang in [#14](https://github.com/Dstack-TEE/dstack/pull/14)
- Merge pull request #13 from Dstack-TEE/port_map by @kvinwang in [#13](https://github.com/Dstack-TEE/dstack/pull/13)
- Support for mapping host port to CVM by @kvinwang
- Merge pull request #12 from Dstack-TEE/rm-mkguest by @kvinwang in [#12](https://github.com/Dstack-TEE/dstack/pull/12)
- Fix compilation error by @kvinwang
- Merge pull request #9 from Dstack-TEE/py-tappd by @kvinwang in [#9](https://github.com/Dstack-TEE/dstack/pull/9)
- Support for setting alt names in derive_key by @kvinwang
- Add fn derive_key by @kvinwang
- Update README by @kvinwang
- Merge pull request #8 from Dstack-TEE/ccel by @kvinwang in [#8](https://github.com/Dstack-TEE/dstack/pull/8)
- Handle eventlogs by @kvinwang
- Support for parsing CCEL logs by @kvinwang
- Set default PCCS URL to PCS by @kvinwang
- Update dcap-qvl by @kvinwang
- Merge pull request #7 from Dstack-TEE/ratls-verify by @kvinwang in [#7](https://github.com/Dstack-TEE/dstack/pull/7)
- Add subcommand rand by @kvinwang
- Auto refresh by @kvinwang
- Merge pull request #6 from Dstack-TEE/instance-id by @kvinwang in [#6](https://github.com/Dstack-TEE/dstack/pull/6)
- Update README for address by instance id and passthrough by @kvinwang
- Use instance url instead of app url for dashboard by @kvinwang
- Merge pull request #5 from Dstack-TEE/passthrough by @kvinwang in [#5](https://github.com/Dstack-TEE/dstack/pull/5)
- Better base domain striping from SNI by @kvinwang
- Fix IPs in build.sh by @kvinwang
- Merge pull request #4 from Dstack-TEE/define-report-data by @kvinwang in [#4](https://github.com/Dstack-TEE/dstack/pull/4)
- Define quote report_data format and check the cert pubkey by @kvinwang
- Remove app id preview by @kvinwang
- Merge pull request #3 from Dstack-TEE/app-compose by @kvinwang in [#3](https://github.com/Dstack-TEE/dstack/pull/3)
- Switch to App compose format by @kvinwang
- Turn deploy into dialog by @kvinwang
- Check config by @kvinwang
- Better error message by @kvinwang
- Merge pull request #2 from Dstack-TEE/upgrade-app by @kvinwang in [#2](https://github.com/Dstack-TEE/dstack/pull/2)
- Support for App Upgrade by @kvinwang
- Store issued certs to fs by @kvinwang
- Merge pull request #1 from Dstack-TEE/contributors by @kvinwang in [#1](https://github.com/Dstack-TEE/dstack/pull/1)
- Update repo URL by @kvinwang
- Update README.md by @kvinwang
- Remove rproxy and implement our own by @kvinwang
- Fix md syntax by @kvinwang
- Update Cargo.lock by @kvinwang
- Update README.md by @kvinwang
- Fix utf8 decoding error in log by @kvinwang
- Default to show 1 hour logs by @kvinwang
- Implement TLS passthrough by @kvinwang
- Move deployed containers up by @kvinwang
- Optimiza tappd dashboard by @kvinwang
- Sort by create time by @kvinwang
- Support for start/remove by @kvinwang
- Support for reloading VMs by @kvinwang
- Modify manifest when stop vm by @kvinwang
- Use vm name and image name by @kvinwang
- Pretify console.html by @kvinwang
- Add link to tproxy by @kvinwang
- Support for bare log lines by @kvinwang
- Fix cvm log lines by @kvinwang
- Default to use dstack-0.1.0-dev by @kvinwang
- Add CID pool by @kvinwang
- Streaming API for CVM logs by @kvinwang
- Fix v9 mount name by @kvinwang
- Minor log fix by @kvinwang
- Add api to get Docker logs by @kvinwang
- Add subcommand add-caa by @kvinwang
- Don't add wg if exists by @kvinwang
- Better log by @kvinwang
- Soundness CAA setting by @kvinwang
- Support for adding CAA by @kvinwang
- Refine logs by @kvinwang
- Report error when CT log missing by @kvinwang
- CT log support for tproxy by @kvinwang
- Minor rename by @kvinwang
- Minor refactor by @kvinwang
- Use fs_err by @kvinwang
- Add auto renew feature by @kvinwang
- Add some doc comments by @kvinwang
- Adapt yocto by @kvinwang
- Make tdx-guest compatible with kernel 6.6 by @kvinwang
- Make mod tdx-guest compatible with yocto by @kvinwang
- Move tdx-guest src to root by @kvinwang
- Use syncconf instead of setconf by @kvinwang
- Use rinja for tproxy page by @kvinwang
- Use rinja instead of minijinja by @kvinwang
- Fix tests by @kvinwang
- Simplify the config file format by @kvinwang
- Minor rename by @kvinwang
- Mod default build config values by @kvinwang
- Minor HTML label change by @kvinwang
- Truncate rootfs hash to 64 by @kvinwang
- Better permission require in prepare_env.sh by @kvinwang
- Turn /tapp/config to /tapp by @kvinwang
- Show containers in Tappd by @kvinwang
- Fix invalid url by @kvinwang
- Fix incomplate build.sh by @kvinwang
- Fix empty attestation in CaCert by @kvinwang
- Enable ssh passwd login by @kvinwang
- Fix run scripts by @kvinwang
- Portmap for tproxy by @kvinwang
- Move the rpc crates into it's main crate by @kvinwang
- Use rproxy as a library by @kvinwang
- Change default config for kms by @kvinwang
- Teepod can run CVMs now by @kvinwang
- Add rpc List by @kvinwang
- Reconfig wg and proxy on startup by @kvinwang
- Truncate app id to 40 chars by @kvinwang
- Fix wg config issues by @kvinwang
- Optimize makefile by @kvinwang
- Fix a warning by @kvinwang
- Update ubuntu to 20240911 by @kvinwang
- Initramfs works now by @kvinwang
- Update kmfs by @kvinwang
- Update README.md by @kvinwang
- Refactor initrd by @kvinwang
- Create certgen by @kvinwang
- Implement derive key by @kvinwang
- Fix wg & rproxy config issues by @kvinwang
- Gen cert signed by ca file by @kvinwang
- Record empty app-id in MR by @kvinwang
- Fix panic in gen-ra-cert by @kvinwang
- Remvoe ifname from config by @kvinwang
- Use wg-quick to config wg interface by @kvinwang
- Exclude self-ip from the client pool by @kvinwang
- Add tests by @kvinwang
- Add EventLog by @kvinwang
- Better logs display by @kvinwang
- Fix mutlpile instance start failure by @kvinwang
- Fix initramfs hooks by @kvinwang
- Implement vm deployment by @kvinwang
- Port teepod to prpc by @kvinwang
- Add rpc TdxQuote by @kvinwang
- Implement rpc DeriveKey for tappd by @kvinwang
- Implement kdf for rcgen::KeyPair by @kvinwang
- Load app key by @kvinwang
- Use fs-err for better error message by @kvinwang
- Minor rename by @kvinwang
- Refactor kms-rpc file structure by @kvinwang
- Add --get-ra-cert by @kvinwang
- Implement RA RPC by @kvinwang
- Add Attestation extractor by @kvinwang

### Removed
- Remove a todo comment by @kvinwang
- Remove ubuntu-based image making by @kvinwang
- Remove app_info from cert by @kvinwang
- Remove deps on openssl by @kvinwang
- Remove the account_id workaround by @kvinwang
- Remove error in build.sh by @kvinwang
- Remove unused code by @kvinwang
- Remove certs dir by @kvinwang

## New Contributors
* @Leechael made their first contribution
* @nanometerzhu made their first contribution
* @h4x3rotab made their first contribution
[unreleased]: https://github.com/Dstack-TEE/dstack/compare/v0.6.1..HEAD
[0.6.1]: https://github.com/Dstack-TEE/dstack/compare/v0.6.0..v0.6.1
[0.6.0]: https://github.com/Dstack-TEE/dstack/compare/v0.5.11..v0.6.0
[0.5.5]: https://github.com/Dstack-TEE/dstack/compare/v0.5.4..v0.5.5
[0.5.4]: https://github.com/Dstack-TEE/dstack/compare/v0.5.3..v0.5.4
[0.5.3]: https://github.com/Dstack-TEE/dstack/compare/v0.5.2..v0.5.3
[0.5.2]: https://github.com/Dstack-TEE/dstack/compare/v0.5.1..v0.5.2
[0.5.1]: https://github.com/Dstack-TEE/dstack/compare/v0.5.0..v0.5.1
[0.5.0]: https://github.com/Dstack-TEE/dstack/compare/v0.4.2..v0.5.0
[0.4.2]: https://github.com/Dstack-TEE/dstack/compare/dev-v0.4.0.0..v0.4.2
[dev-v0.4.0.0]: https://github.com/Dstack-TEE/dstack/compare/v0.3.4..dev-v0.4.0.0
[0.3.4]: https://github.com/Dstack-TEE/dstack/compare/v0.3.4-beta..v0.3.4
[0.3.4-beta]: https://github.com/Dstack-TEE/dstack/compare/v0.3.3..v0.3.4-beta
[0.3.3]: https://github.com/Dstack-TEE/dstack/compare/v0.3.2..v0.3.3
[0.3.2]: https://github.com/Dstack-TEE/dstack/compare/v0.3.1..v0.3.2

<!-- generated by git-cliff -->
