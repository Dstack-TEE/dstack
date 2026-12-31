# Upgrading from dstack 0.5.x to 0.6.0

Most apps move to 0.6.0 by switching the guest image. They keep their app ID,
their keys, and their encrypted data disk, and the 0.5.x guest API keeps
working unchanged. A few changes in the new guest OS can still stop an app
from starting, so read [Upgrading an app](#upgrading-an-app) before you switch.

If you run your own dstack infrastructure, upgrade it first, in this order:
KMS, Gateway, then VMM hosts. See
[Upgrading the infrastructure](#upgrading-the-infrastructure).

The full list of changes is in the [changelog](../CHANGELOG.md#060---2026-09-28).

## What's new

- **Guest API v1.** A versioned API, `dstack.guest.v1`, with domain-separated
  key derivation, GPU evidence, and one attestation call that works on every
  platform. See [guest-api-v1.md](./guest-api-v1.md).
- **More platforms.** One attestation model covers Intel TDX, AMD SEV-SNP,
  AWS Nitro Enclaves, AWS NitroTPM, and GCP Confidential VMs.
- **A new guest OS.** Guest images are built with Debian and mkosi, are
  reproducible, and ship a kernel build tree for out-of-tree modules.
- **Gateway health checks.** An app can opt in to keep unhealthy instances out
  of load balancing (see [app-health-checks.md](./app-health-checks.md)).
- **Networking and storage.** Bridge and macvtap networking with vhost-net
  multiqueue, dm-verity volumes, and data disks that return deleted blocks to
  the host.
- **Hardening.** Every component had a security pass, and every
  administrative API now requires authentication.

## Upgrading an app

### Breaking changes to check

Go through this list before you switch the image. Each item can stop an app
from starting, or change what it sees.

**`pre_launch_script` runs in strict mode.** The script is now sourced under
`set -euo pipefail`, so an unset variable or a failing command aborts the app
start. Give optional variables a default and guard commands that may fail:

```bash
# 0.5.x: silently empty when DSTACK_DOCKER_USERNAME is not set
if [[ -n "$DSTACK_DOCKER_USERNAME" ]]; then ...

# 0.6.0
if [[ -n "${DSTACK_DOCKER_USERNAME:-}" ]]; then ...
docker login ... || echo "registry login failed"
```

**GPU CVMs must pass GPU attestation to boot.** When a GPU is attached, the
guest now attests it at boot and stops if the GPU is not in confidential
computing mode, has debug or DevTools mode on, lacks secure boot, or cannot be
attested. This applies to 0.5.x app-compose files too. Attestation needs
outbound access to NVIDIA's RIM and OCSP services. To boot without it, opt out
explicitly, which changes the compose hash:

```json
{
  "manifest_version": "3",
  "requirements": {
    "gpu_policy": { "attest_gpu": false }
  }
}
```

**Legacy iptables is gone.** The guest kernel only has nf_tables. Containers
that call `iptables-legacy`, or images that default to it (some VPN,
WireGuard, and firewall images), fail. Switch them to `iptables-nft`. See
[guest-netfilter-capabilities.md](./guest-netfilter-capabilities.md).

**Environment variables arrive exactly as encrypted.** In 0.5.x a newline in a
value reached the container as the two characters `\n`, and a trailing
backslash could swallow the next variable. Now the app gets the value byte
for byte. An app that converts `\n` back into newlines, for example in a PEM
key, keeps working; one that relies on the escaped form must change.

**An encrypted environment that cannot be decrypted stops the boot.** 0.5.x
dropped it silently and started the app without its secrets. This happens
when an app ships encrypted environment variables but runs without a KMS.

**Two guest API calls changed behavior.** `EmitEvent` always fails, because
runtime RTMR3 events are now owned by the system; bind your data through
`report_data` in a quote instead. `GetQuote` answers on Intel TDX only; use
`Attest` on other platforms. Every other call of the 0.5.x API behaves as
before (see [guest-api-v0.md](./guest-api-v0.md)).

**`manifest_version` must be 1, 2, or a string.** A numeric value above 2 is
rejected. Write newer versions as strings, for example `"3"`.

### What stays the same

The app ID, the v0 keys from `GetKey`, and the data disk carry over, because
the disk key is derived as before and the disk format is unchanged. Socket
paths (`/var/run/dstack.sock`, `/var/run/tappd.sock`), the `/dstack` working
directory, allowed environment variable names, and `docker_config` all work as
before. Back up important data anyway, since the release tests do not cover
moving a data disk between image versions.

The container runtime moves to newer versions of the same tools:

| | 0.5.x | 0.6.0 |
|---|---|---|
| Linux kernel | 6.9 | 6.18 |
| Docker Engine | 25.0 | 26.1 |
| Docker Compose | 2.26.0 | 2.26.1 |
| NVIDIA driver | 595.58.03 | 595.91.07 |
| NVIDIA Container Toolkit | 1.14 | 1.19 |

### Improvements you may notice

- Containers can use more than one CPU (`cpus: 2`); 0.5.x pinned Docker to
  CPU 0.
- With compose `include:`, containers from included files are no longer
  removed as orphans on reboot.
- The app starts only after the guest agent is ready, so
  `/var/run/dstack.sock` is always available to it.
- A Gateway registration failure no longer stops the boot.
- The data disk releases deleted blocks to the host, and the first boot on
  0.6.0 starts a one-time `zpool trim`. Set `storage_discard: false` to opt
  out, which changes the compose hash.

### Updating the SDK

Apps keep working with the 0.5.x SDK. In the 0.6.0 SDK, the unsuffixed
`DstackClient` means the v1 client, which needs a 0.6.0 guest. To stay on the
0.5.x API, rename it:

```python
from dstack_sdk import DstackClientV0

client = DstackClientV0()
```

```ts
import { DstackClientV0 } from '@phala/dstack-sdk'

const client = new DstackClientV0()
```

Other changes in the 0.6.0 SDK:

- Deep imports of the v0 modules gain a `_v0` suffix, for example
  `dstack_sdk.dstack_client_v0`.
- The Python v0 client emits a `DeprecationWarning`, which fails test suites
  that turn warnings into errors.
- JavaScript v0 methods reject on failure instead of resolving to an empty
  object.
- The wallet adapters reject TLS keys; derive wallets from `get_key()`.

**Recheck compose hashes computed with the Go or Python SDK.** Before 0.6.0,
those helpers dropped some app-compose fields, and Go escaped `<`, `>` and
`&`, so a whitelisted hash may not match what the CVM measures. Recompute it
with the 0.6.0 SDK, whitelist the correct value, and remove the stale one.

### Moving to guest API v1

Moving is optional. **v1 `GetKey` derives different keys from v0 for the same
name**, so an app that holds assets under a v0 key must migrate them: derive
the v1 key, move the assets with a transaction signed by the v0 key, and only
then switch. v1 attestations and v1-issued RA-TLS certificates also need KMS
and verifiers 0.5.9 or later. See
[the v1 migration guide](./guest-api-v1.md#migration-from-the-unversioned-api).

### Switching the image

1. Check the breaking changes above, and update the app-compose if needed.
2. Whitelist the 0.6.0 `os_image_hash` from the
   [release notes](https://github.com/Dstack-TEE/dstack/releases/tag/mkosi-os-v0.6.0)
   with `addOsImageHash` (see [onchain-governance.md](./onchain-governance.md)).
   If you changed the app-compose, whitelist its new compose hash too.
3. Update the CVM to the 0.6.0 image and restart it.

Unchanged app-compose bytes keep the same compose hash. The 0.6.0 web UI
writes `manifest_version: "3"` when you move an app to a 0.6.0 image, which
changes the hash and prevents rolling back to a 0.5.x image. Use `vmm-cli` if
you need to keep the hash.

## Upgrading the infrastructure

This section is for operators who run their own KMS, Gateway, and VMM.

Register the new measurements before you deploy: the 0.6.0 `os_image_hash`,
the new KMS CVM's `mrAggregated` (`addKmsAggregatedMr`), and the new compose
hashes of the KMS and Gateway apps. Up to KMS 0.6.3 the contracts need no
upgrade; later releases need one first (see [KMS](#kms)). Component images moved
from Docker Hub to `ghcr.io/dstack-tee`, for example
`ghcr.io/dstack-tee/dstack-kms:0.6.0`.

The KMS and Gateway admin APIs now fail closed: with the admin API enabled but
no `auth_token` or `htpasswd_file`, the service refuses to start. Listener
settings moved to `[listeners.*]` in 0.6.5: from then on both services refuse a
file that has them in the old places, and name the new ones. 0.6.0 to 0.6.4 read
only the old places, with `[core.admin]` for `[listeners.admin]`, and ignore the
new ones silently. Other removed keys are ignored.

| Combination | Works? |
|---|---|
| 0.5.8 or later KMS onboarding a 0.6.0 to 0.6.3 KMS | Yes |
| 0.5.x KMS onboarding a 0.6.4 or later KMS | No; go through 0.6.0 to 0.6.3 |
| 0.6.0 to 0.6.3 KMS onboarding a later KMS | Yes, after an [authorization upgrade](#kms) |
| 0.5.5 or earlier KMS onboarding a 0.6.0 KMS | No; onboard a 0.5.8+ KMS first |
| 0.5.x KMS serving 0.6.0 guests | Yes, with limits (see [KMS](#kms)) |
| 0.5.x and 0.6.0 Gateway nodes in one cluster | Serve traffic, but do not sync |
| 0.5.x guest image on a 0.6.0 VMM | Only without `key_provider_id` |

### KMS

A KMS seals its root key to its own measurements, so you cannot upgrade one in
place: deploy a new KMS CVM next to the old one and onboard it, following
[deployment.md](./deployment.md#adding-kms-replicas-onboarding). Both sides must
authorize each other first: the new KMS allows the old `mrAggregated`, and the
old KMS allows the new `mrAggregated` and `os_image_hash`. After onboarding,
compare the KMS CA public keys; the CA certificate itself is reissued.

From 0.5.x to a current release takes two hops, 0.5.x to 0.6.3 and 0.6.3 to the
current one. KMS 0.6.4 and later refuse a source whose certificate carries no OS
image hash, and a 0.5.x certificate may carry none.

1. **Onboard a KMS of 0.6.0 to 0.6.3 from the 0.5.x KMS**, which must be 0.5.8 or
   later. Keep the listener settings of the 0.5.x file as they are. A 0.5.x
   source has no admin listener, so leave `source_token` empty and point
   `source_url` at its public RPC port:

   ```bash
   curl -X POST "http://<new-kms>:9203/prpc/Onboard.Onboard?json" \
     -H "Content-Type: application/json" \
     -d '{"source_url": "https://<old-kms>:9201/prpc", "source_token": "", "domain": "kms.example.com"}'
   ```

   To stay on 0.6.0 to 0.6.3, stop here.

2. **Upgrade authorization and register root epoch 0.** A joining KMS of 0.6.5 or
   later checks its source against the root CA that its auth backend reports, and
   fails with `the auth API reports no root CA key` until epoch 0 is registered.
   In this order:

   1. With on-chain authorization, upgrade the `DstackKms` contract with
      `script/Upgrade.s.sol:UpgradeKms`, as described in
      [Production upgrades](../dstack/kms/auth-eth/script/README.md#production-upgrades).
      Apps deployed before keep working for app epoch 0.

      Then wait until the upgrade is finalized, about 13 minutes on Ethereum
      mainnet. The new `auth-eth` reads finalized blocks and asks the contract
      for its root epochs on every request. Deployed earlier, it fails, and the
      running KMS releases no keys. This call answers `0` once you can go on:

      ```bash
      cast call --block finalized <DstackKms> "rootEpochCount()(uint256)" --rpc-url $RPC_URL
      ```
   2. Upgrade the auth backend, `auth-eth` or `dstack-auth`, to the release of
      the new KMS. In the `dstack-auth` config, set `kmsContractAddr` to the KMS
      app ID. It holds one ID, so the old and the new KMS must have the same. A
      custom webhook must implement the
      [authorization protocol](../dstack/kms/README.md#authorization-protocol)
      and report `rootCaPubkey` in `GET /`.

      If `auth-eth` runs in the KMS CVM, as in `compose-dev.yaml` and the KMS CVM
      tutorial, skip this and leave the running CVM as it is. Its `auth-eth` works
      with the upgraded contract while root epoch 0 is current, and the new KMS
      CVM brings its own.
   3. Register the existing root public keys as epoch 0, as in step 1 of
      [Rotating KMS Root Keys](./deployment.md#rotating-kms-root-keys); the other
      steps there are only for a rotation. The keys and their attestation are the
      `bootstrap_info` in `KMS.GetMeta` of the KMS that generated them, so save it
      before you remove that KMS. From KMS 0.5.5 and earlier it has `quote` and
      `eventlog` instead of `attestation`: convert them with
      `dstack-kms legacy-attestation`, which KMS 0.6.4 and later have. The script
      and its variables are in the
      [script README](../dstack/kms/auth-eth/script/README.md).

      A KMS that joined, or bootstrapped itself with `auto_bootstrap_domain`, has
      no `bootstrap_info`. The public keys are still in its `KMS.GetMeta`, as
      `k256_pubkey` and in `ca_cert` (the DER SubjectPublicKeyInfo of that
      certificate). The contract also wants an evidence URL, and checks only that
      it is not empty. If `kmsInfo()` of the contract still
      has a quote and an event log, convert and publish those before you
      register. Otherwise publish the RPC certificate of a running KMS: signed by
      the root CA and with an attestation in it, it shows that an attested KMS
      holds the CA key, but not where the keys were generated.
   4. Check that `GET /` of the auth backend returns `rootCaPubkey`. `auth-eth`
      reads finalized blocks by default, so this can take a while. If it runs in
      the KMS CVM, check instead that the `cast call` above now answers `1`.

   From then on, the contract takes measurements per root epoch: use
   `addKmsAggregatedMrAtEpochs(0, 0, ...)` and `addOsImageHashAtEpochs(0, 0, ...)`.
   Do not require KMS launch tickets or restrict TEE variants while a KMS older
   than 0.6.4 is running: the contract then refuses its requests.
   On AMD SEV-SNP, also publish the TCB list that 0.6.6 and later need (see
   [AMD SEV-SNP](./amd-sev-snp.md)).

3. **Onboard the current release from the 0.6.0 to 0.6.3 KMS.** Its admin
   listener is off by default and speaks plain HTTP, so it cannot hand over keys
   there: use its public RPC URL and an empty `source_token`, as in step 1. This
   needs `core.onboard.public_key_handover` on the source, which is on by default
   up to 0.6.3. Give the new KMS the settings below. Once it runs, later
   releases onboard from its admin listener, as deployment.md describes.

Keep the old KMS running until every client has moved. While a 0.5.x KMS still
verifies 0.6.0 guests, it can only measure guests with exactly 2 GiB or at
least 2816 MiB of memory, and it must be able to download the 0.6.0 image.

Configuration changes. Leave those that name a later release until you go on to
it in step 3:

- Since 0.6.5, move `[rpc]` to `[listeners.guest]`, `[rpc.tls]` to
  `[listeners.default.tls]`, `address` and `port` of `[core.onboard]` to
  `[listeners.onboard]`, `[default]` to `[listeners.default]`, and
  `[core.admin]` to `[listeners.admin]`. Delete `[rpc.tls.mutual]`: with it left
  in place, the KMS does not start.
- Since 0.6.6 the root keys are in `core.keyring_dir`, by default
  `/var/lib/kms/keyring`, and `cert_dir` defaults to `/var/lib/kms/certs`. The
  volumes of the 0.5.x compose files do not cover these folders, and root keys
  outside a volume are lost when the container is recreated. Before you deploy
  such a release, check that the compose file sets `keyring_dir` on the volume:
  `/kms/keyring` for one at `/kms`. For one at `/etc/kms`, set
  `keyring_dir = "/etc/kms/keyring"` and `cert_dir = "/etc/kms/certs"`. The KMS
  CVM tutorial up to 0.6.5 mounts its volume at `/etc/kms/certs`, which does not cover
  `/etc/kms/keyring`: there, set `keyring_dir = "/etc/kms/certs/keyring"` and the
  same `cert_dir`. `[listeners.default.tls]` must name the files in `cert_dir`.
- `core.admin_token_hash` is ignored, and with the admin listener on, the KMS
  then says that no credential is configured. The setting is now
  `listeners.admin.auth_token_hash` (since 0.6.4).
- Admin RPCs such as `ClearImageCache` now live on the admin listener. It is off
  by default until 0.6.3, and answers over HTTPS since 0.6.4.
- Key release on AMD SEV-SNP, AWS NitroTPM, and AWS Nitro Enclaves stays off
  until you set `sev_snp_key_release`, `aws_nitro_tpm_key_release`, or
  `nitro_enclave_key_release`.
- `core.pccs_url` and the `PCCS_URL` environment variable are ignored. Set your
  PCCS as `pccs` in `[core.attestation.urls]`; without it, the KMS asks Phala's,
  `https://pccs.phala.network`.
- `core.onboard.public_key_handover` now defaults to `false`, which removes
  `KMS.GetKmsKey` from the public port (since 0.6.4). While a 0.5.x KMS still
  onboards from this cluster, it can only use that public entry, so set the
  option to `true` on the source node, and remove it once every node is
  upgraded.
- Since 0.6.4, a KMS without a key handover path does not start. Configure the
  admin listener with TLS (`key` and `certs` in `[listeners.default.tls]` or
  `[listeners.admin.tls]`) and an admin token, or turn it off with
  `listeners.admin.enabled = false` and set
  `core.onboard.public_key_handover = true`. The built-in default enables the
  admin listener with TLS, so it needs `listeners.admin.auth_token`,
  `DSTACK_KMS_ADMIN_TOKEN` or `listeners.admin.auth_token_hash` to start. In a
  KMS app compose, which is public, use `auth_token_hash` with a high-entropy
  random token (`openssl rand -hex 32`), since its hash can be brute-forced
  offline.
- Auto-bootstrap refuses to overwrite existing root keys.

If you use `auth-simple`, replace it with `dstack-auth`, which reads the same
config file; see
[Migrating from auth-simple](./dstack-auth-operations.md#migrating-from-auth-simple).
Compared with 0.5.x auth-simple, an empty `devices` list now denies every device
unless `allowAnyDevice` is true. To also deny a non-`UpToDate` TCB or any
advisory ID, as auth-simple did by default, set
`"allowedTcbStatuses": ["UpToDate"]` and `"allowedAdvisoryIds": []`; without
them dstack-auth checks neither.

### Gateway

Upgrade the Gateway after the KMS cutover, one node at a time: stop a node,
update its compose to the 0.6.0 image, and start it again. Its data directory
is migrated in place, so registrations, certificates, and DNS credentials
carry over, and traffic keeps flowing through the other nodes.

0.5.x and 0.6.0 nodes do not sync with each other, so avoid admin changes
during the rollout and finish it promptly.

Configuration changes. The `[listeners.*]` names are those of 0.6.5 and later.
Keep the old ones, with `[core.admin]` for `[listeners.admin]`, until you go on to
it: 0.6.0 to 0.6.4 ignore the new ones silently.

- Set `listeners.admin.auth_token`, or `ADMIN_API_TOKEN` for the Gateway image;
  the admin API had no authentication in 0.5.x.
- The image writes its own `gateway.toml`. In one you maintain, move `address`,
  `port` and `[tls]` with its `[tls.mutual]` into `[listeners.guest]`, the other
  top-level settings into `[listeners.default]`, and `[core.admin]` to
  `[listeners.admin]`.
- `[core.debug]` is now `[listeners.debug]`, with `enabled` instead of
  `insecure_enable_debug_rpc`. `insecure_skip_attestation` is gone, and a
  Gateway without a guest agent no longer starts.
- A certificate configured in `[core.proxy]` is ignored. Install it with
  `Admin.ImportCert` instead (see [dstack-gateway.md](./dstack-gateway.md)).
- `core.pccs_url` and `PCCS_URL` are ignored, as in the KMS. The standard compose
  file passed the VMM's `cvm.pccs_url` as `PCCS_URL`, so a Gateway that used it
  needs the setting too. Set `pccs` in `[core.attestation.urls]`; for the Gateway
  image, in a file mounted at `/etc/gateway/gateway.toml`.

### VMM hosts

Install the 0.6.0 `dstack-vmm` and restart it. Running CVMs are not touched,
but each picks up the new behavior on its next start.

**Check 0.5.x apps that set `key_provider_id` first.** A 0.6.0 VMM writes
their `MRCONFIGID` in a format that 0.5.x guest images reject, so the CVM
restarts in a loop. Move those apps to the 0.6.0 image when you upgrade their
host.

Configuration changes in `vmm.toml`:

- `qemu_hotplug_off` defaults to `true`, which changes the ACPI tables and
  RTMRs of every CVM on its next start. Update any allowlist that pins MRs. A
  host without GPUs can set it to `false` to keep its measurements.
- Bridge and macvtap networking runs through `netd`, started as
  `dstack-vmm netd`. Install it before the VMM (see
  [bridge-networking.md](./bridge-networking.md)).
- `[auth]` now guards the whole API and web UI. `vmm-cli` takes `--token` or
  `DSTACK_VMM_TOKEN`.
- Keep `gateway_urls` while any 0.5.x CVM runs on the host; the new
  `gateway_clusters` setting is read only by 0.6.0 guests.
