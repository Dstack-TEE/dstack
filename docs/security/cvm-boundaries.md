This document describes the dstack defined information exchange channels between CVM and the outside world.

## Network layer

### Virtual Native Network
dstack currently uses QEMU's user-mode network stack to create a virtual network for the CVM. In this setup, QEMU (running on the host) simulates the gateway, DNS, and DHCP services. The CVM should treat these network components as untrusted.

### Wireguard Network
When dstack-gateway is enabled, it establishes a secure Wireguard network connection between the workload CVM and dstack-gateway CVM.
External clients connect to the workload CVM through dstack-gateway using the CVM's ZT-HTTPS domain. For clients, ZT-HTTPS ensures no man-in-the-middle attacks can occur between them and the workload CVM. However, workload developers should note that incoming traffic might come from either dstack-gateway or the QEMU native network.

## Host Shared Folder
dstack OS requires a host shared folder to be attached to the CVM. It copies the following files from the host shared folder to the CVM:

| File | Purpose |
|------|--------|
| app-compose.json | Main application configuration |
| .instance-info | Instance metadata |
| .sys-config.json | System configuration |
| .encrypted-env | Encrypted environment variables |
| .user-config | Application-specific configuration |

### app-compose.json
This is the main configuration file for the application in JSON format:

| Field | Since | Type | Description |
|-------|-------|------|-------------|
| manifest_version | 0.3.1 | integer | Schema version (currently defaults to "2") |
| name | 0.3.1 | string | Name of the instance |
| runner | 0.3.1 | string | Name of the runner (currently defaults to "docker-compose") |
| docker_compose_file | 0.3.1 | string | YAML string representing docker-compose config |
| docker_config | 0.3.1 | object | (Removed since 0.5.5) Additional docker settings (currently empty) |
| kms_enabled | 0.3.1 | boolean | Enable/disable KMS |
| gateway_enabled | 0.3.1 | boolean | Enable/disable gateway |
| local_key_provider_enabled | 0.3.1 | boolean | Use a local key provider |
| key_provider_id | 0.5.1 | string | Optional pin for the key provider identity (hex-encoded bytes). For `kms` this is the KMS CA public key; for `local` the sealing-provider MR. For `tpm`, `sev-snp`, `tdx-seal` and `none` it must be an empty string — the TPM app-root public key is instance-specific and is not used as a provider id or measured as one. When empty, any provider is accepted; its identity is still recorded in the `key-provider` launch event. |
| public_logs | 0.3.3 | boolean | Whether the guest agent serves container logs on port 8090. Defaults to `false`. |
| public_sysinfo | 0.3.3 | boolean | Whether the guest agent serves system info on port 8090. Defaults to `false`. Covers the sysinfo and GPU blocks of the dashboard and `/metrics`, including the `dstack_gpu_*` series (since 0.6.0), which expose each GPU's UUID and PCI bus address alongside utilization, memory, temperature and power. `dstack_gpu_info` also carries each GPU's PCIe Device Serial Number. |
| public_tcbinfo | 0.5.1 | boolean | Whether `Info` on port 8090 includes the app-compose document, the VM config and the TCB info. Defaults to `true`. Attestations carry the VM config either way; see [the two gates](../guest-api-auth.md#the-two-gates). |
| allowed_envs | 0.4.2 | array of string | List of allowed environment variable names. An entry may be `NAME: spec` to also constrain the value, see [Environment value specs](#environment-value-specs). |
| no_instance_id | 0.4.2 | boolean | Disable instance ID generation |
| secure_time | 0.5.0 | boolean | Whether secure time is enabled |
| pre_launch_script | 0.4.0 | string | Prelaunch bash script that runs before `docker compose up`. It runs *after* dockerd, so containers restored by a Docker restart policy can already be running when it executes. Do not build security gates on it — see [security-best-practices.md](./security-best-practices.md#security-semantics-must-not-depend-on-pre_launch_script-running-first). |
| init_script | 0.5.5 (string), 0.6.0 (string[]) | string or string[] | Up to 5 Bash scripts executed in order prior to dockerd startup, so they always complete before any container starts, on every boot; a string is treated as a one-element array. Multiple scripts require string `manifest_version: "3"` so older guests fail closed. MrConfigV3 binds the hashes only for manifest v3. |
| storage_fs | 0.5.5 | string | Filesystem type for the data disk of the CVM. Supported values: "zfs", "ext4", "bcachefs". default to "zfs". **ZFS:** Checksums every block, so a modified block fails the read. **ext4:** Lower overhead and faster I/O for database workloads; checksums metadata but not file data, so a modified block is not detected. **bcachefs:** Checksums data and metadata like ZFS; requires a guest OS image that ships the bcachefs module, and does not support swap. |
| storage_discard | 0.6.0 | boolean | Return unused data-disk blocks to the host. Defaults to `true` so encrypted sparse images track live data instead of historical writes. Set to `false` if revealing filesystem allocation and deletion patterns to the host is unacceptable. |
| requirements.platforms | 0.6.0 | array of string | Attestation platforms the guest may boot on: `dstack-tdx`, `dstack-gcp-tdx`, `dstack-amd-sev-snp`, `dstack-nitro-enclave`, `dstack-aws-nitro-tpm`. The guest refuses to start on any other platform. Omitted means any supported platform, so the compose boots wherever its KMS admits it; an empty list allows none. Set it to the platforms the app is actually deployed on, with string `manifest_version: "3"` so older guests fail closed instead of ignoring it. |
| requirements.ephemeral_data_disk | 0.6.3 | boolean | Start every boot with an empty data disk. The guest formats the data disk before any app code runs, so app code sees nothing an earlier boot wrote. With storage encryption on (the default), each boot formats the disk with a fresh LUKS volume key. Guest OS releases after 0.6.8 also protect it with a random key that exists only in guest memory, so ciphertext they wrote with this option on, including a disk image the host rolled back, can no longer be decrypted, and a later boot without this option initializes the disk again. Releases 0.6.3 to 0.6.8 use the app's disk key instead: whoever holds that key and an old disk image can decrypt it, and a boot without this option opens the disk with the data of the last boot. When upgrading from them, boot once with the option still on before turning it off. With encryption off, old blocks may remain readable on the raw device. Images and container layers live on the data disk, so every boot pulls them again. Defaults to `false`. Requires string `manifest_version: "3"`. |
| requirements.unsafe_allow_disk_migration | 0.6.7 | boolean | **Strongly discouraged.** Let the guest re-key a data disk left at older KMS key epochs after a key rotation instead of refusing to boot on it. Re-keying keeps the volume key, which the old root and any copy of the old LUKS header (held by every host or snapshot that saw the disk) reveal, so whoever holds them can read and modify the disk for good, including after the migration; disabling the flag later does not help. Use a fresh data disk instead. Defaults to `false`. Requires string `manifest_version: "3"`. |
| swap_size | 0.5.5 | string/integer | The linux swap size. default to 0. Can be in byte or human-readable format (e.g., "1G", "256M"). |
| key_provider | 0.5.6 | string | Key provider type. Supported values: "none", "kms", "local", "tpm", "sev-snp", "tdx-seal". `sev-snp` and `tdx-seal` derive keys from the CPU's hardware sealing key on the current host. GCP vTPM and AWS EC2 NitroTPM are part of their platform trust models. The Dstack platform can use VMM-managed swtpm for seal/unseal and restart persistence, but it offers no protection against the host and is intentionally not accepted by remote verifiers. |

The five-script limit bounds runtime-event-log and MrConfigV3 growth while
allowing several independently approved infrastructure initialization stages.

The hash of this file content is extended as the dstack `compose-hash` launch event. On TDX-family platforms the launch event is measured into RTMR3. On AWS NitroTPM it is measured into non-resettable SHA384 PCR14 before the `system-ready` launch boundary. Remote verifiers extract and replay this event during attestation.


### .instance-info
This file contains metadata about the application instance:

| Field | Description |
|-------|-------------|
| app_id | The application ID. This is the deploy-time `app_id` from this file; when it is unset it defaults to the SHA256 digest of the app-compose.json (truncated to the first 20 bytes). The deploy-time value is honored in all key-provider modes. |
| instance_id | The instance ID: the SHA256 digest of instance_id_seed \|\| app_id, followed on GCP and AWS by a per-instance platform binding, truncated to the first 20 bytes. Empty if no_instance_id is true in app-compose.json. The CVM computes it itself, and the VMM leaves it empty in this file when it cannot know the result. The host supplies the seed, so the instance ID is unique only together with the app ID: identify an instance by the (app_id, instance_id) pair |
| instance_id_seed | The 20-byte random seed that determines the instance ID. Generated by the CVM when empty. A seed of another length is used as given, with a warning, so an existing CVM keeps its instance ID |

The hash of this file is not extended as a single measurement. Instead, the `app_id` and `instance_id` are extended as separate dstack launch events named `app-id` and `instance-id`. On TDX-family platforms those events go into RTMR3. On AWS NitroTPM they go into SHA384 PCR14.

> Because `app_id` can be pinned at deploy time (it is not necessarily derived from
> `compose_hash`), a relying party that authorizes on `app_id` MUST also verify the
> `compose_hash` independently — the two are separate measurements.

### .sys-config.json

This file contains system configuration in JSON format:

| Field | Type | Description |
|-------|------|-------------|
| kms_urls | array of string | List of KMS service URLs |
| gateway_urls | array of string | List of gateway service URLs |
| pccs_url | string | URL of the PCCS service (used when dstack components need to verify a remote TD CVM or SGX enclave) |
| nvidia_attestation_proxy_url | string | Optional persistent OCSP and RIM cache used by NVIDIA local GPU attestation |
| docker_registry | string | URL of the docker registry |
| host_api_url | string | VSOCK URL of host API |
| vm_config | string | JSON string of VM configuration (os_image_hash, cpu_count, memory_size) |

The hash of this file is not extended to any RTMR because each field has its own security mechanism:

| Field | Security Mechanism |
|-------|-------------------|
| kms_urls | URLs themselves aren't security-critical. The trust anchor is the KMS root public key, which is extended as the `key-provider` launch event. On TDX-family platforms this is RTMR3; on AWS NitroTPM this is PCR14. Keys obtained from KMS will either successfully decrypt/encrypt the disk or fail-and-abort. |
| gateway_urls | URLs aren't security-critical. Trust is established through CA certificates from KMS. App CVM and dstack-gateway CVM verify each other's CA certificates to ensure they're under the same KMS authority. |
| pccs_url | URL isn't security-critical. Trust is anchored by the root public key pinned in the attestation verification program. |
| nvidia_attestation_proxy_url | The URL is not a collateral trust anchor. The measured guest verifies NVIDIA signatures and the signed OCSP validity window, and continues to require a fresh GPU evidence nonce. A bad endpoint can withhold collateral and cause a denial of service, but cannot forge a successful attestation or replay an expired `good` response. |
| docker_registry | Docker daemon verifies image integrity using the pinned image hashes in the docker-compose file. |
| host_api_url | Used only for reporting or encrypted sealing key transport. An incorrect URL doesn't create security vulnerabilities. |
| vm_config | Informs the CVM to report virtual hardware info to KMS when requesting keys. KMS uses this info to calculate expected RTMRs and verify image hash. If tampered with, image hash verification would fail and no keys would be distributed. |

It does not make sense to measure the entire sys-config.json, because it is not deterministic and measuring it would make the verification process troublesome.

### .encrypted-env
dstack uses encrypted environment variables to allow app developers to securely load sensitive configuration values into the CVM. Since these variables are temporarily stored on the host server before being loaded into the CVM, encryption ensures host servers cannot access the confidential data.

#### Encryption Workflow:

1. **Initial Setup**:
   - App developer specifies required environment variables in app-compose.json via VMM client Web UI or CLI

2. **Client-Side Encryption**:
   - VMM client fetches the App's encryption public key from KMS using the app_id
   - KMS provides the public key with an ECDSA k256 signature
   - VMM client verifies the signature to confirm the encryption public key is legitimate
   - VMM client then:
     * Converts environment variables to JSON bytes
     * Generates an ephemeral X25519 key pair
     * Computes a shared secret using the ephemeral private key and encryption public key
     * Uses the shared key as a 32-byte key for AESGCM
     * Encrypts the JSON with AESGCM using a random IV
     * Creates final encrypted value: ephemeral public key || IV || ciphertext

3. **Deployment**:
   - App developer deploys the App with all configuration and encrypted values
   - VMM server stores this as .encrypted-env in the shared host directory

4. **CVM Decryption Process**:
   - CVM requests app keys from KMS using env_crypt_key (equivalent to encryption public key's private key)
   - CVM derives the shared secret using the ephemeral public key via X25519 key exchange
   - CVM decrypts the ciphertext using AESGCM with the derived shared secret
   - CVM parses the JSON and only stores variables listed in allowed_envs from app-compose.json
   - CVM validates variable names and checks each value against the specs given in allowed_envs
   - Final result is stored as /dstack/.host-shared/.decrypted-env.json and passed to app-compose.service through `dstack-util exec-with-env`, which rejects variables outside allowed_envs and checks the values against the specs again

This file is not measured to RTMRs, and the envelope is not bound to an instance or compose hash: the KMS derives `env_crypt_key` from the app ID alone, so the host can withhold the file or replay any earlier ciphertext for the same app. It is highly recommended to add application-specific integrity checks, such as a version or expiry inside the plaintext, at the application layer. See [security-best-practices.md](./security-best-practices.md) for more details.

#### Environment value specs

Since 0.6.7, an `allowed_envs` entry may be `NAME: spec`, such as `PORT: int(1..=65535)`; the space after the colon is optional, and `NAME` must be `[A-Za-z_][A-Za-z0-9_]*`, at most 255 bytes, with nothing between it and the colon. The CVM refuses to boot when the encrypted environment gives `NAME` a value that does not match the spec. Before the application starts, after every `init_script` has run, a variable that is still not set counts as empty, so `NAME` is required unless its spec accepts the empty string, as one ending in `?` does. This last check is made by `app-compose.service`; a program that reads `.decrypted-env` on its own does not get it. A spec is one of:

| Spec | Accepts |
|------|---------|
| `int` | any integer within `i128` |
| `int(1..=65535)` | integers from 1 to 65535 |
| `int(0\|1024..<65536)` | 0, or integers from 1024 up to but excluding 65536 |
| `float` | any decimal number, compared exactly |
| `float(0<..=1)` | decimals above 0 and up to 1 |
| `/mainnet\|testnet/` | values the regex matches in full |
| `int(1..=65535)?` | the empty string, or integers from 1 to 65535 |

A range is `start..=end` or `start..<end`; a `<` after `start` excludes it, and either side may be omitted. Numbers must be canonical (no `+`, leading zeros, exponent or whitespace) and at most 64 bytes. Regexes use the Rust `regex` syntax. A trailing `?` makes any spec accept the empty string as well. A spec is at most 4096 bytes. In a regex, `\d` and `\w` also match non-ASCII digits and letters; write `[0-9]` and `[A-Za-z0-9_]` for ASCII only. A name listed more than once must match every spec given for it.

`dstack-util validate-env` applies specs to values an `init_script` takes from unmeasured sources such as `.user-config`. It checks `NAME: spec` arguments, plus the `allowed_envs` specs of an app compose file given with `--compose`, the same way the boot does. Values come from the command's environment, or from a JSON object of names to string values given with `--env-file`; names without a spec are not checked. The arguments and `allowed_envs` together are also the list of permitted names: any other variable in the environment or the `--env-file` is an error unless `--allow-unlisted` is given. A bare `NAME` argument permits a variable without constraining it, and must itself be a valid variable name, so a mistyped `:` is an error. Only take specs from measured input: the arguments in `init_script` or `/dstack/app-compose.json`.

```bash
PORT=$(jq -r .port /dstack/.host-shared/.user-config)
PORT=$PORT dstack-util validate-env --allow-unlisted 'PORT: int(1024..=65535)' || exit 1

dstack-util validate-env --compose /dstack/app-compose.json --env-file env.json || exit 1
```

`dstack-util import-env` is the shorthand for the common case: it copies variables from the `env` object of `.user-config` into `.decrypted-env.json` and `.decrypted-env`, so the app receives them like encrypted environment variables. Name the variables, or pass `--all` for every variable under `env`. Each one must be in `allowed_envs` and match its specs there; a named variable that `env` lacks counts as empty. A variable the encrypted environment already set to a different value is an error, and the size limits of the encrypted environment apply.

```bash
dstack-util import-env RPC_API_KEY
```

`app-compose.service` passes `--compose /dstack/app-compose.json` to `dstack-util exec-with-env`, so an `init_script` that rewrites `.decrypted-env.json` cannot hand the application a variable that is not in `allowed_envs` or a value that breaks a spec there.

Guests older than 0.6.7 treat `NAME: spec` as a name that no variable can have, so they drop the variable rather than deliver it unchecked.

### .user-config
This is an optional application-specific configuration file that applications inside the CVM can access. dstack OS simply stores it at /dstack/.host-shared/.user-config without any measurement or additional processing, unless `requirements.launch_token_hash` is set in app-compose.json — in that case the guest reads the launch token from JSON path `dstack.launch_token` in this file and fails closed at boot, before key provisioning, unless its SHA-256 matches the pinned hash.

Application developers should perform integrity checks on user_config at the application layer if necessary.

## APIs

dstack provides several API services for communication between components. These APIs define the boundaries and information exchange channels between the CVM and external systems.

### VSOCK-based Guest API Service

The dstack-guest-agent listens on VSOCK port 8000 inside the CVM, providing interfaces for the dstack-vmm to query guest information and gracefully shut down the guest.

| Service | Purpose |
|---------|--------|
| GuestApi | Provides guest information and control functions |

**Available Methods:**

| Method | Description | Return Type |
|--------|-------------|------------|
| Info | Get basic guest information | GuestInfo |
| SysInfo | Get system information | SystemInfo |
| GpuInfo | Get GPU information | GpuInfoResponse |
| NetworkInfo | Get network configuration | NetworkInformation |
| ListContainers | List running containers | ListContainersResponse |
| Shutdown | Gracefully shut down the guest | Empty |

Only `Info` reads a `public_*` switch: `tcb_info` is empty when `public_tcbinfo`
is `false`. The host gets the system, GPU and network information and the
container list whatever the app-compose says.

Full specification: [guest_api.proto](../../dstack/guest-api/proto/guest_api.proto)

### VSOCK-based Host API Service

The dstack-vmm listens on a configured VSOCK port on the bare-metal host system. This service allows the CVM to report boot progress and retrieve keys from the local key provider.

| Service | Purpose |
|---------|--------|
| HostApi | Provides host information and key management |

**Available Methods:**

| Method | Description | Parameters | Return Type |
|--------|-------------|------------|------------|
| Info | Get host information | Empty | HostInfo |
| Notify | Send notification to host | Notification | Empty |
| GetSealingKey | Retrieve sealing key | GetSealingKeyRequest | GetSealingKeyResponse |

Full specification: [host_api.proto](../../dstack/host-api/proto/host_api.proto)

### HTTP-based Public Guest API Service

The dstack-guest-agent runs an HTTP server on port 8090 inside the CVM. By
default it refuses callers it cannot identify: every route needs a scope, granted
by a signed token or by the host's `guest_agent_api` sys-config. Anonymous access
is an explicit host choice. [guest-api-auth.md](../guest-api-auth.md) covers the
scope vocabulary and the token issuers.

Anonymous access is an exposure decision, not a confidentiality one. Whether
container logs, sysinfo and the app-compose document are served here at all is
still decided by the app's measured `public_logs` / `public_sysinfo` /
`public_tcbinfo` switches, which a scope cannot widen.
[The two gates](../guest-api-auth.md#the-two-gates) lists what they do not
cover.

Since dstack 0.6.0 the listener serves two API surfaces, selected by URL path
alone: the frozen v0.5.11 `Worker` service at `/prpc` (equivalently
`/prpc/v0`), and the versioned `dstack.guest.v1` `Worker` service at
`/prpc/v1`. The frozen surface is closed and never changes again; new
capability arrives only on v1. [guest-api-v1.md](../guest-api-v1.md) is the
normative specification of the v1 surface, including its status-code and
version-probing rules.

Neither surface returns key material, and no caller chooses what gets signed
or attested. That boundary, not the method list, is what makes this listener
safe to expose: key material and caller-chosen attestation live only on the
internal Unix socket (`/var/run/dstack.sock`), which is not a CVM boundary —
it is reachable only by the application itself. An application that re-exports
that socket has moved the boundary itself, and everything behind it moves with
it.

**Frozen `Worker` (`/prpc`, alias `/prpc/v0`):**

| Method | Description | Return Type |
|--------|-------------|------------|
| Info | Get application information | AppInfo |
| Version | Get guest agent version | WorkerVersion |
| GetAttestationForAppKey | Attest the key the agent derives for the app | GetQuoteResponse |

**v1 `Worker` (`/prpc/v1`):**

| Method | Description | Return Type |
|--------|-------------|------------|
| Info | Get application identity, plus configuration unless `public_tcbinfo` is `false` | InfoResponse |
| Version | Get guest agent version | VersionResponse |
| Health | Report whether the application is serving | HealthResponse |

The host can open every method to anonymous callers, so each is bounded in what
it costs and in what it says:

- `Health` (v1) answers from a cache the agent refreshes on its own timer, so a
  call costs a lock and a clone however many callers there are. It reveals
  whether the app opted into health gating, its current verdict, and — when the
  app declared a `health_status_file` — the path it named and which parsing
  rule failed. That last part is a narrow oracle for whether a path exists and
  what shape its first two lines have; the path itself is part of the
  app-compose document, and `Health` can show it even when `public_tcbinfo` is
  `false`. The file's *contents* are never quoted back. If the app opted in
  without such a file, `Health` names the containers that are not healthy; like
  the dashboard's container table below, that has no `public_*` switch.
- `GetAttestationForAppKey` (frozen) generates a fresh platform attestation per
  call, and is the only method here that does so unconditionally. It has no
  v1 counterpart on purpose: a v1 application attests its own key through the
  internal socket (`/v1/GetKey`, then `/v1/Attest`) and serves the result
  itself, so the public listener never gained a second attestation-on-demand
  entry point.
- Both `Info` methods serve identity from a cache decoded once at startup; if
  that decode failed, retries are throttled to one attempt per interval. Unless
  `public_tcbinfo` is `false`, the frozen `Info` reads `tcb_info` on every call,
  with a quote where the platform has no local read. It also starts the demo
  certificate request behind `app_cert` (a quote plus a KMS round trip), which
  runs one at a time and, after a failure, at most once per interval.
- Both `Info` methods honour the app's `public_tcbinfo` choice, with different
  reach. The frozen one blanks `tcb_info` and `vm_config` but always serves
  `key_provider_info`. The v1 one blanks `app_compose`, `vm_config`, and
  `key_provider_info`, and carries no measurement registers or event log at
  all — those are attestation data and belong to the internal `Attest`, where
  a quote vouches for them. Identity and the measurement hashes are always
  visible on both surfaces.

The service also provides a web dashboard at the root URL (`/`) showing basic CVM information. View the dashboard template [here](../../dstack/guest-agent/templates/dashboard.html).

Full specifications: [agent_rpc.proto](../../dstack/guest-agent/rpc/proto/agent_rpc.proto) for the frozen surface, [agent_rpc_v1.proto](../../dstack/guest-agent/rpc/proto/agent_rpc_v1.proto) for v1.
