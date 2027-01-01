# dstack Security Model

dstack protects your code and data from infrastructure operators. Using TEE hardware isolation, your workloads run in encrypted memory that the host cannot read or modify. You can cryptographically verify that your exact code runs in genuine TEE hardware.

This document helps you evaluate whether dstack's security model fits your needs.

## Trust Boundaries

dstack removes the need to trust most infrastructure operators. On TEE platforms such as Intel TDX and AMD SEV-SNP, the cloud or host operator cannot read your protected memory, modify your measured code, or access your secrets without detection. On AWS EC2 NitroTPM attested instances, AWS Nitro is part of the trusted platform, and the untrusted party is the workload AWS account administrator/operator. Network attackers cannot intercept your traffic because TLS terminates inside the attested environment with keys controlled by that environment (Zero Trust HTTPS). Docker registries cannot serve malicious images because the guest verifies SHA256 digests before pulling.

The primary trust input is **attested platform hardware**. On bare metal, dstack supports Intel TDX and AMD SEV-SNP; SEV-SNP instances in public clouds are not supported yet. AWS EC2 NitroTPM attested instances use a different trust root: the AWS Nitro system and AWS NitroTPM attestation PKI. In that mode, the threat model protects against the workload AWS account administrator and EC2 operator actions, but AWS remains trusted. For GPU workloads, you also trust **NVIDIA GPU hardware**, NVIDIA's attestation PKI/RIMs, and its revocation service (or NRAS when a deployment selects remote verification). These are hardware-level trust assumptions.

Everything else is verifiable.

**The dstack OS** is measured during boot and recorded in the attestation quote. You verify it by rebuilding from the [`os/`](../../os/) source and comparing measurements, or by checking that the OS hash is whitelisted in a governance contract you trust.

**The KMS** runs in its own TEE with its own attestation quote. You verify it the same way you verify any dstack workload.

### What dstack Cannot Protect

TEE technology has inherent limitations. Side-channel attacks against TEE hardware are researched actively, and microarchitectural vulnerabilities are discovered periodically. Hardware vendors release TCB updates to address these, so keep your TCB version current.

dstack protects the execution environment, not your application code. Bugs in your application remain exploitable. Secrets that you log or transmit insecurely can still leak. Your code must follow secure development practices.

Infrastructure operators can still deny service. They can shut down your workload, throttle resources, or block network access. If availability matters, plan for redundancy across providers.

**Persistent-storage freshness, integrity, and availability.** Disk encryption protects the confidentiality of data at rest, not its integrity: the LUKS2 volume carries no authentication tag, so detecting a modified block is left to the filesystem. The default ZFS checksums every block and fails the read; with `storage_fs` set to ext4, file data is not checksummed and a modified block reaches the application. Neither filesystem proves that an attached disk represents the latest application state. An infrastructure operator can withhold, delete, replace, or restore an earlier valid encrypted disk image. Applications that require rollback-resistant state must anchor a monotonic version or state commitment in an external trusted service, ledger, or equivalent freshness mechanism.

## Security Guarantees

### Confidentiality

| Layer | Protection | Mechanism |
|-------|------------|-----------|
| Memory | Encrypted at runtime | TEE hardware encryption |
| Disk | Encrypted at rest | Per-app keys from KMS (AES-256-GCM) |
| Environment | Encrypted in transit | X25519 ECDH + AES-256-GCM |
| Network | Encrypted end-to-end | Zero Trust HTTPS (TLS terminates in TEE) |

### Integrity

| Component | Verification | Measurement |
|-----------|--------------|-------------|
| Hardware/platform | Vendor signature | TDX/SNP quote, NitroTPM Attestation Document, or Nitro Enclave document |
| Firmware and boot path | Boot measurement | TDX/SNP MRTD and RTMR0-2, or AWS NitroTPM PCR4/PCR7/PCR12 |
| OS image | Reproducible image measurement | dstack OS image hash and platform reference measurements |
| Application launch identity | Event-log replay | RTMR3 on TDX-family platforms, SHA384 PCR14 on AWS NitroTPM |
| Application runtime telemetry | Event-log replay when policy requires it | RTMR3 on TDX-family platforms; SHA384 PCR14 on AWS NitroTPM (same event lane as launch; TDX RTMR3 analogue) |

### Isolation

Each application derives unique keys from the KMS based on its identity. Instance-level secrets use the instance ID to create unique disk encryption keys. No keys are shared between different applications.

## GPU Security for AI Workloads

dstack supports NVIDIA H100, H200, and B200 GPUs in confidential compute mode for AI inference and training workloads.

### How It Works

GPUs are passed through via VFIO to the TEE-protected CVM. Before key provisioning, `dstack-util setup` inventories every VGA/3D-controller PCI function, rejects non-NVIDIA display devices, and runs NVIDIA's local `nvattest` verifier over every NVIDIA-driver-visible GPU with a fresh nonce. On PPCIe it also appraises the NVSwitches. Without a collateral proxy, dstack uses nvattest's built-in appraisal. The complete boot record is saved at `/run/nvidia-gpu-attestation/attestation.out`, or `ppcie-attestation.out` in the same directory for PPCIe.

An application may additionally set `requirements.gpu_policy` to an object with the following deny-unknown-fields schema:

- `attest_gpu` (boolean, default `true`): require local NVIDIA GPU attestation before enabling an attached GPU. Setting this to `false` skips attestation and is an explicit reduction in protection.
- `rego` (optional string): a Rego v0 script evaluated with the nvattest output's `claims` array as `input`. It must define the boolean entrypoint `data.policy.nv_match` in `package policy`.
- `allow_devtools` (boolean, default `false`): skip dstack's NVML DevTools check. It cannot make a DevTools GPU boot with `attest_gpu` on: DevTools changes the GPU's signed measurements, so NVIDIA's appraisal fails. DevTools lifts the GPU's profiling and debugging restrictions and must not be used in production.
- `allow_debug` (boolean, default `false`): permit an attestation claim whose `dbgstat` is `enabled`.
- `allow_insecure_boot` (boolean, default `false`): permit an attestation claim whose GPU `secboot` value is false.

nvattest sets `dbgstat` to `disabled` and `secboot` to `true` exactly when the measurements match, and dstack always requires `measres == "success"`, so `allow_debug` and `allow_insecure_boot` currently have no effect.

The optional Rego v0 policy can enforce deployment-specific claims. A minimal `app-compose.json` containing one looks like this; replace the placeholder with the policy source:

```json
{
  "manifest_version": "3",
  "name": "gpu-app",
  "runner": "docker-compose",
  "requirements": {
    "gpu_policy": {
      "rego": "<rego-v0-policy>"
    }
  }
}
```

For example, the following policy requires exactly one H100 whose `hwmodel` matches the value emitted by `nvattest`:

```rego
package policy
default nv_match = false

nv_match {
  count(input) == 1
  input[0].hwmodel == "GH100 A01 GSP BROM"
}
```

The policy must define the boolean rule `data.policy.nv_match`. Its `input` is the complete `claims` array from `nvattest`; when no attestation is performed, `input` is `[]`, so the example also rejects a launch without exactly one attested GPU.

After measuring `compose-hash`, dstack enters the GPU setup gate and JCS-canonicalizes the original `requirements.gpu_policy` JSON value, then measures its SHA-256 digest in a `gpu-policy-hash` event. When the field is absent—including when `requirements` itself is absent—both parsing and measurement use the default empty object `{}`. Thus an omitted policy and an explicit `{}` have the same digest, while any explicitly present field, including an explicit default value, changes the digest. MrConfigV3 GPU launches also carry this digest as the optional `gpu_policy_hash` field; non-GPU launches omit it for compatibility. When the field is present, the guest compares it with the digest computed from app-compose; when it is absent, the guest skips this MrConfigV3 check. The MrConfigV3 document is bound by TDX `MR_CONFIG_ID` or SEV-SNP `HOST_DATA`, so the host cannot substitute a different GPU policy when this optional binding is present without changing the platform launch identity. The typed policy used for enforcement applies omitted-field defaults and rejects unknown fields. If GPU attestation is enabled and NVIDIA GPUs are present, dstack attests them and applies the basic settings and optional Rego policy before setting the GPU ready state. When no attestation claims are produced—because no GPU is attached or `gpu_policy.attest_gpu` is false—Rego is still evaluated with an empty array as `input` before any ready-state transition. This lets an application reject a launch whose attested GPU count is wrong. A false, undefined, malformed, or non-boolean Rego result stops boot before key provisioning.

Up to five init scripts may be configured. Their ordered SHA-256 digests are
measured as `init-script-hash` runtime events on platforms with a quoted
runtime register. MrConfigV3 also carries the ordered digest list; on SEV-SNP,
the signed report's `HOST_DATA` binds the exact canonical MrConfigV3 document.
An omitted `init_script_hashes` field disables this check,
while an explicit empty list requires app-compose to contain no init scripts.
When present, the guest compares the list with hashes computed from app-compose
before continuing boot. Current VMMs serialize the field explicitly for
manifest v3 launches, including `init_script_hashes: []` when the list is empty.

The policy digest is remotely verifiable on each supported platform, but through different carriers:

- **TDX:** `gpu-policy-hash` contains the raw 32-byte digest and is measured into RTMR3. Replay the event log and compare the result with the quote's RTMR3, then compare the event payload with the expected digest. When an MrConfigV3 document includes `gpu_policy_hash`, TDX `MR_CONFIG_ID` additionally binds that field.
- **AWS NitroTPM:** the same `gpu-policy-hash` event is extended into non-resettable SHA384 PCR14. Replay the PCR14 event chain against the signed NitroTPM Attestation Document, then compare the payload with the expected digest.
- **AMD SEV-SNP:** there is no quote-bound runtime event register in the current stack. The signed SNP report's `HOST_DATA` binds the exact MrConfigV3 document, whose `compose_hash` covers the app-compose file and so the policy in it; the guest stops boot if that file does not match. GPU launches also put the digest in `MrConfigV3.gpu_policy_hash`. Verify the SNP report and `HOST_DATA` binding, then compare the policy, or the field when present, with the expected one.

The NVML GPU count must match the guest PCI inventory. The ordinary CC path requires NVML to report CC ON, and every GPU that reports a signed mode must report a CC mode (`spt` or `mpt`). On HGX H200, an 8-GPU, 4-NVSwitch Protected PCIe (PPCIe) launch can instead pass with CC OFF. NVML only selects this path; the decision rests on signed evidence. dstack verifies fresh GPU and NVSwitch claims against the same nonce, requires every GPU's signed mode to be `ppcie` and every NVSwitch's signed lock status to be locked, and checks that the device identities are distinct within each set and that the claims describe the expected fabric topology, following [NVIDIA's PPCIe verification flow](https://docs.nvidia.com/attestation/attestation-client-tools-ppcie-sdk-cpp/latest/ppcie_architecture.html). The image's `nvattest` is patched to expose the two signed fields: `x-nvidia-gpu-mode` from the GPU report's `FEATURE_FLAG`, and `x-dstack-switch-lock-status` from the NVSwitch report's `SWITCH_LOCK_STATUS`. Host-reported NVML and NSCQ state is not evidence: the guest driver reads the CC and DevTools states from GPU registers over MMIO, which the host can emulate.

DevTools must be OFF unless the measured policy explicitly permits it. This NVML check only gives an early, specific error; the signed evidence is what excludes DevTools. Its firmware and driver measurements differ from NVIDIA's reference values, so `measres` is not `success`. The typed claim checks always require `measres == "success"`; by default they also require `dbgstat == "disabled"` and `secboot == true` on every appraised device, including switches. The latter two checks have explicit opt-ins. Application Rego receives the GPU claims only, in both modes. dstack sets the GPU ready state only after the boot checks and optional Rego policy succeed. The dstack CPU/guest boot chain is verified independently through measured boot; `secboot` refers to NVIDIA's appraisal, not UEFI Secure Boot in the CVM.

### Dual Attestation

GPU workloads require verification of both hardware components. The CPU TEE quote verifies the CVM and its measured guest code. NVIDIA-signed evidence, checked against NVIDIA RIMs and certificate status by `nvattest`, verifies the GPU appraisal. After the optional policy and ready-state operations succeed, dstack emits a `gpu-attestation` launch event before `system-ready`. Its versioned payload records the number of appraised devices, asserted CC/DevTools state, aggregate signed-claim debug and secure-boot status, and SHA-256 of the complete nvattest JSON output (claims and detached EAT). On TDX, both `gpu-policy-hash` and `gpu-attestation` are append-only RTMR3 events; they are never derived from application-controlled `report_data`.

For a successful TDX GPU launch, the GPU-relevant RTMR3 event order is:

```text
compose-hash
init-script-hash (zero or more, in configured order)
gpu-policy-hash
instance-id
boot-mr-done
os-image-hash (KMS key provider only)
gpu-attestation
key-provider
```

The GPU gate itself runs before the app keys are requested, and a failed gate stops the boot before any key is released. Of its events, only `gpu-attestation` is extended after key provisioning. Its `evidence_sha256` covers `nvattest` output made with a fresh nonce on every boot, and the TPM key provider seals its seed to the runtime register (PCR14 on GCP and AWS). Extending a per-boot value before the unseal would make the sealed seed unrecoverable after a reboot.

`gpu-policy-hash` is emitted even for a GPU-less launch. `gpu-attestation` is emitted only after an attached GPU passes `nvattest`, the built-in checks, the optional Rego policy, and the NVML state checks. Its UTF-8 JSON payload has this shape:

```json
{
  "version": 3,
  "provider": "nvidia",
  "devices": 1,
  "cc_mode": "on",
  "devtools": false,
  "dbgstat": "disabled",
  "secboot": true,
  "evidence_sha256": "<sha256-of-complete-nvattest-json>"
}
```

`devtools` is the aggregate NVML state and is true if any device has DevTools
mode enabled. It is host-reported; the signed `measres` check is what excludes
DevTools. `dbgstat` and `secboot` summarize the NVIDIA-signed claims:
`dbgstat` is `enabled` if any device reports enabled, and `secboot` is true only
if every device reports secure boot. The complete per-device claims remain in
the boot-time evidence committed by `evidence_sha256`.

`/v1/Attest` returns that complete boot-time `nvattest` record when the request sets `include_boottime_gpu_evidence`; it runs no new attestation. `AttestResponse.boottime_gpu_evidence` is a list of `GpuEvidenceBundle`, each carrying `vendor`, `format`, and `evidence`. The boot record is the bundle whose `vendor` is `nvidia` and whose `format` is `nvidia-nvattest-boottime-json-v1`, or `nvidia-nvattest-boottime-ppcie-json-v1` for PPCIe; its `evidence` is hex-encoded bytes that decode to the exact boot record as the agent read it from disk (the `nvattest` output for ordinary CC). The on-demand format, `nvidia-nvattest-collect-evidence-json-v1`, comes from `/v1/AttestGpu` and is fresh evidence against a caller nonce; it is deliberately distinct because a verifier for one does not appraise the other. To bind the API result to TDX evidence: verify the quote, replay the event log to the quote's RTMR3, require exactly one pre-`system-ready` `gpu-attestation` event, decode its JSON payload, select the boot-time bundle by `format`, and compare `evidence_sha256` with `SHA-256(hex_decode(bundle.evidence))`. Hash the decoded bytes, not the JSON string as returned and not a re-serialized form: parsing and re-serializing changes the digest and breaks the comparison. Only after this comparison should the verifier inspect the returned claims. This exact-byte comparison includes any whitespace or trailing newline in the decoded record.

For PPCIe, the event has `version: 4` and `cc_mode: "ppcie"`; `devices` still counts GPUs. Its debug and secure-boot summaries cover both GPUs and NVSwitches. The bundle `format` is not measured, so after verifying the digest, check that it agrees with the measured event version and `cc_mode`. The decoded record is a JSON object with `gpu_output` and `nvswitch_output` containing hex-encoded exact stdout from the two local `nvattest` runs. Ordinary CC launches keep the version 3 event and raw `nvattest` output.

A verifier must replay the measured event log, require exactly one `gpu-policy-hash` event immediately after `compose-hash` and any `init-script-hash` events, and compare its 32-byte payload with the expected policy digest (`SHA-256(JCS({}))` for the omitted/default policy). When MrConfigV3 includes `gpu_policy_hash`, it must match the same digest. When GPU protection is required, the verifier must also require exactly one pre-`system-ready` `gpu-attestation` event with `devices > 0` and, when applicable, the expected deployment count. The raw boot record file is not trusted by itself; if it is supplied for inspection, its digest must match the `gpu-attestation` event.

### GPU Threat Model and Lifetime

The GPU gate assumes a malicious host/VMM and untrusted host-provided PCI topology, while trusting the CPU TEE, the measured dstack guest/kernel, NVIDIA hardware/firmware roots, and the cryptography used by both attestation chains. Availability is out of scope.

The events make the following **boot-time** statement: immediately before key provisioning, all attached VGA/3D PCI functions were NVIDIA devices, their count matched the NVML inventory, nvattest returned one fresh successfully appraised claim for each device, the measured application policy accepted those claims and GPU state when present, the NVML protection-mode and DevTools checks passed (and on PPCIe, the four NVSwitches also passed the switch-state, evidence, and fabric checks), and setting the GPU ready state succeeded. This closes these cases:

- A GPU-less launch cannot be presented as a GPU-verified launch because it has no `gpu-attestation` event.
- A mixed launch cannot attest only its TEE-capable subset. Non-NVIDIA display GPUs are rejected, and the sysfs, NVML, and nvattest claim counts must all agree. A CC-off NVIDIA GPU outside an appraised PPCIe fabric cannot pass the gate.
- Copying another CVM's result into a file or `report_data` does not work. Only measured pre-application code can place the event before `system-ready`, and event-log replay binds it to the quoted RTMR/PCR value.

This is **not a lifetime or physical co-location guarantee**. After `system-ready`, an application with sufficient guest privileges can unload the NVIDIA driver, and a malicious host may attempt PCI hot-remove/replacement or proxy GPU traffic. The boot event remains a true historical statement but does not prove that the same device is still attached. dstack also cannot rule out a live relay/cuckoo attack to a genuine remote GPU: current Hopper/Blackwell deployments do not provide a CPU-TEE-verifiable TEE-I/O/TDISP device binding. Applications that mutate the driver or PCI topology are outside this guarantee; higher-assurance deployments must prevent that behavior and re-attest before using a newly initialized GPU; the guest-agent `/v1/AttestGpu` API does that re-check against a caller-chosen nonce, returning bundles tagged `nvidia-nvattest-collect-evidence-json-v1` rather than the boot-time format. On PPCIe it covers the GPUs only, not the NVSwitches. Being an NVIDIA report, its result is subject to the same relay caveat as any attestation-time GPU sample: it establishes that a genuine CC-enabled GPU is reachable and responsive now, not that the device is bound to this TD, so it must not be forwarded to a remote relying party as proof of GPU possession.

AMD SEV-SNP gets the same boot-time statement from the gate itself. The launch `MEASUREMENT` covers the dstack OS that runs the gate, and `HOST_DATA` binds the `compose_hash` that fixes the policy. Because the gate runs before key provisioning and before the application starts, and stops boot on any failure, a verified SNP report from the running application proves that the gate passed under that policy. Even on TDX, `gpu-attestation` records the guest's own appraisal of the GPU rather than a GPU-signed report, so both platforms rest on the same measured gate.

What SNP lacks is the per-boot record. It has no runtime measurement register in the current dstack stack, so a `gpu-attestation` event or boot-time evidence carried beside an SNP report is not bound to it and must not be accepted as evidence. The default policy also accepts a launch with no GPU, so an SNP verifier that requires GPU protection must check that the measured policy keeps `attest_gpu` on and that its Rego rule requires the expected GPU count. A measured vTPM/PCR channel would let SNP carry the per-boot record as TDX does.

### AI Workload Protection

Models and training data stay within the hardware-protected environment. The infrastructure operator cannot access model weights, training data, or inference inputs/outputs. Response integrity is provable through cryptographic signatures generated inside the TEE. Performance overhead is minimal, achieving approximately 99% efficiency compared to native execution.

## Chain of Trust

dstack implements layered verification from platform hardware to application identity. Each layer is measured and included in signed attestation evidence. The exact register names are platform-specific.

```
┌─────────────────────────────────────────────────────────────────┐
│  Signed attestation evidence                                    │
│  ├── Platform: vendor signature proves genuine platform          │
│  ├── Boot: firmware, kernel, initrd, cmdline, rootfs state       │
│  ├── Launch identity: app/config/KMS binding event chain         │
│  └── Freshness binding: challenge, report_data, nonce, or key    │
├─────────────────────────────────────────────────────────────────┤
│  dstack launch event log                                        │
│  ├── compose-hash: SHA256 of your app-compose.json              │
│  ├── instance-id: Unique per deployment                         │
│  └── key-provider: KMS root CA public key                       │
└─────────────────────────────────────────────────────────────────┘
```

**Hardware/platform layer.** The platform provides the root of trust. TDX and SEV-SNP quotes are signed by CPU-vendor attestation roots. AWS NitroTPM Attestation Documents are signed by the AWS NitroTPM attestation PKI. TDX and SEV-SNP verification surfaces a TCB status. AWS NitroTPM does not expose a dstack-style TCB status, so policy must rely on attestation mode, AWS signature verification, boot PCRs, image hash, and dstack launch-event replay.

**OS layer.** The dstack OS is measured during boot. On TDX-family platforms, MRTD captures the virtual firmware, and RTMR0-2 capture firmware configuration, kernel, initramfs, and command-line state. On AWS NitroTPM, policy checks the AWS boot PCRs for the selected boot path, currently PCR4, PCR7, and PCR12, plus the dstack OS image hash. You verify integrity by computing expected measurements from the monorepo OS source and comparing them to signed evidence.

**Application launch layer.** Your application launch identity includes the compose-hash, app ID, instance ID, key-provider identity, and OS image hash. On TDX-family platforms, dstack extends those events into RTMR3. On AWS NitroTPM, dstack extends those launch events into non-resettable SHA384 PCR14 and treats `system-ready` as the launch boundary. Each container image must use SHA256 digest pinning. This proves which normalized container configuration was authorized before key release.

**Runtime telemetry layer.** Application-owned runtime events remain available after launch. On AWS NitroTPM they extend the same SHA384 PCR14 event lane as OS launch events (like TDX RTMR3). Policy may still treat `system-ready` as a logical boundary when interpreting the event log; there is no separate PCR23 runtime split.

**Key management layer.** The KMS root CA public key is recorded in the key-provider launch event. This binds your workload to a specific KMS instance. The KMS itself runs with its own attestation evidence, so you can verify the KMS the same way you verify any workload.

### How `os_image_hash` becomes trusted

The `os_image_hash` carried in `vm_config` is not trusted just because the guest
or host reports it. The verifier first validates the hardware-signed quote, then
uses the quoted measurements to bind `os_image_hash` to the software that
actually booted.

For the full-image TDX path, the verifier obtains the OS image identified by
`os_image_hash`, checks the image checksum manifest, recomputes the expected
MRTD and RTMR0-2 from the image and VM configuration, and requires those values
to match the measurements in the quote. If the host substitutes either the image
hash or the VM configuration, the recomputed measurements no longer match the
quote.

For the no-image-download TDX lite path, the AMD SEV-SNP path, and the GCP TDX
path,
`os_image_hash` is the unified image identity: `sha256(sha256sum.txt)`. The
`sha256sum.txt` file is the image checksum manifest generated at image build
time. It is a text file whose lines contain a SHA-256 digest and relative file
name for each manifest entry, such as `metadata.json`, the kernel, initrd,
firmware, and the split measurement file. Some launch-critical artifacts are
represented indirectly instead of as direct manifest entries: for example, the
rootfs is committed by the measured `dstack.rootfs_hash` kernel command-line
parameter, the SEV firmware is committed by `measurement.snp.cbor`, and the GCP
UKI Authenticode hash is committed by `measurement.gcp.cbor`. The exact
`sha256sum.txt` bytes are hashed, so the manifest contents, file names,
ordering, and line endings are all part of the image identity.

The attestation carries a copy of the image's `sha256sum.txt` plus the platform
specific measurement material (`measurement.tdx.cbor` or
`measurement.snp.cbor`, or `measurement.gcp.cbor`). The verifier checks that:

1. `sha256(checksum_file) == os_image_hash`;
2. the checksum file contains the expected `measurement.*.cbor` entry and that
   entry hashes to the supplied measurement material;
3. the supplied measurement material replays to the hardware-signed TDX
   MRTD/RTMR values, SEV-SNP launch `MEASUREMENT`/`HOST_DATA`, or the GCP TPM
   UKI event.

Only after these checks pass does the verifier treat the returned
`os_image_hash` as the measured OS image identity. Downstream authorization
systems can then compare that trusted value against an allowlist or governance
contract.

## Verification Checklist

Use this checklist to verify a workload running in a dstack CVM.

**Platform verification:**
- [ ] Attestation quote signature is valid
- [ ] TCB status is up-to-date for platforms that report one
- [ ] AWS NitroTPM evidence verifies to the AWS NitroTPM attestation PKI when running on AWS
- [ ] OS measurements match expected values (MRTD/RTMR0-2, or AWS PCR4/PCR7/PCR12)
- [ ] OS image hash is whitelisted (if using governance)

**Application verification:**
- [ ] compose-hash is the SHA-256 of your app-compose.json
- [ ] All images use SHA256 digests (no mutable tags)
- [ ] Launch event log replays correctly (RTMR3 on TDX-family platforms, PCR14 on AWS NitroTPM)
- [ ] Config commitment matches the expected app/config target (on AWS: PCR14 replay; PCR8 is an optional shortcut — see the [AWS verifier runbook](../aws-ec2-production-verifier-runbook.md))
- [ ] reportData contains your challenge (replay protection)
- [ ] A `report_data` binding to a public key is treated as evidence only together with a live handshake or signature over that key — see [`report_data` domain tags are a parsing convention, not a capability](#report_data-domain-tags-are-a-parsing-convention-not-a-capability)
- [ ] No security-relevant check depends on `pre_launch_script` running before the application; such checks belong in `init_script` or in the application itself

**GPU verification (when required):**
- [ ] The `gpu-attestation` device count is greater than zero and matches the expected deployment
- [ ] Exactly one `gpu-policy-hash` event follows `compose-hash` and any `init-script-hash` events, and its payload matches `SHA-256(JCS(requirements.gpu_policy))` (default `{}` when omitted)
- [ ] When MrConfigV3 includes `gpu_policy_hash`, it matches the same expected GPU policy digest
- [ ] Exactly one `gpu-attestation` event appears before `system-ready`
- [ ] The event reports `cc_mode` `on`, or `ppcie` with `version` 4 for an H200 PPCIe deployment (DevTools is excluded by the signed appraisal, not by the event's `devtools` field)
- [ ] The platform binds the event log to a quoted RTMR/PCR (TDX, NitroTPM)
- [ ] On SEV-SNP, where the event checks above do not apply: the policy bound by `compose_hash` keeps `attest_gpu` on and its Rego rule requires the expected GPU count

**Key management verification:**
- [ ] key-provider matches expected KMS identity
- [ ] KMS attestation is valid

## Verification Design Notes

This section explains two deliberate scoping decisions in how dstack verifies a quote. Both are intentional; the rationale is recorded here so the behavior is not mistaken for an oversight.

### Only application measurement lanes are verified via event-log replay

dstack replays event logs for application identity, not for the base OS boot registers. On TDX-family platforms, that replay target is RTMR3. On AWS NitroTPM, the launch replay target is SHA384 PCR14. RTMR0-2, MRTD, and AWS boot PCRs are taken directly from signed platform evidence and compared against expected values computed offline from OS source and image artifacts.

For TDX evidence, `verify_tdx_quote_with_events` replays `stack.runtime_events` against `rt_mr3` and `decode_app_info*` reads identity from `runtime_events`. Separately, `VersionedAttestation::into_stripped()` trims `platform.event_log` (keeping `imr == 3` plus the three `imr == 0` `ACPI DATA` entries on bare TDX, or `imr == 3` only on GCP TDX); its `imr == 3` entries are not checked against `stack.runtime_events` during `verify()`, so rely on `details.app_info` / `details.boot_info` or `decode_app_info*`. For AWS NitroTPM evidence, dstack carries runtime event records and verifies the PCR14 launch chain against the NitroTPM Attestation Document.

The reason boot-time event log entries are not the verifier contract is that downstream policy compares boot measurements directly to independently reproduced expected measurements. Keeping full boot event logs would bloat evidence and expose extra detail without adding verification capability. Application identity events, by contrast, include deployment-specific values such as compose-hash, key-provider, instance-id, and runtime events. Their event log is the data a verifier needs to prove what was extended into the application measurement lane.

### Why ACPI table verification fails closed on both TDX paths

RTMR0 covers the three ACPI blobs QEMU hands to OVMF (`acpi-loader`,
`acpi-rsdp`, `acpi-tables`). Both TDX paths regenerate those blobs from the VM
shape declared in `vm_config` and require the recomputed digests to equal the
ones the event log reports, then rebuild the expected RTMR0 from the recomputed
values — so the expected measurement depends on nothing the host asserted about
the table contents.

TDX lite mode did not always do this. It used to replay the three reported
digests as measurement inputs, which made RTMR0 reconstruct consistently while
leaving the table contents unconstrained. Regenerating them required running
QEMU, which the lite path exists to avoid; once ACPI generation became a pure
in-process Rust implementation, the reason for the exception disappeared.

Verification is mandatory rather than a reported outcome because the inputs are
host-declared. `swtpm` and `qemu_version` in `vm_config` are asserted by the
untrusted host and are not independently constrained by any other measurement,
so a verifier that accepted "could not generate" as a pass would let a host opt
out of the check by declaring a shape the generator does not model. Both a
digest mismatch and an unmodelable shape therefore reject the attestation. The
practical consequence is that CVMs using the TPM key provider (`swtpm = true`)
cannot be verified on either TDX path, which is what the full-image path
already did.

`vm_config.extra_root_devices` declares root-bus devices a host QEMU wrapper
appends. The ACPI model distinguishes only root ports from other endpoints, so a
verified list says how many devices the host added and where, not what they are.
The layout lands in RTMR0 and so in `mr_system` and `mr_aggregated`: a policy
that allowlists those values admits only the device layouts it has seen.

The guest-side mitigation remains in place as defense in depth. The dangerous
executable part of ACPI is AML (ACPI Machine Language): malicious AML can try to
use `SystemMemory` operation regions through the Linux ACPICA interpreter to
read or write guest physical memory. dstack kernels include the BadAML sandbox
patch (`0002-acpi-sandbox-block-aml-systemmemory-ram-access.patch`), which hooks
the ACPI `SystemMemory` region handler, walks the guest page tables, and denies
AML access to encrypted/private guest RAM. Verification now rejects tampered
tables before the CVM is trusted with keys; the sandbox bounds what tampered
AML could have done in the first place.

### The kernel measurement does not depend on the host's QEMU

QEMU is the boot loader for `-kernel`: it fills in the setup-header fields the
Linux boot protocol expects a boot loader to supply, and OVMF measures the
result into RTMR[1]. QEMU commit `a7542a38f399` ("x86/loader: Don't update
kernel header for CoCo VMs", first released in 10.2.0) stopped rewriting the
header for confidential guests, so the same kernel would otherwise measure
differently depending on which QEMU the host chose to run.

dstack removes that dependency instead of modelling it. The image build fills
in the boot-loader-owned fields of the kernel it ships with the values QEMU
<= 10.1 would write, and dstack's OVMF writes the same values again before the
kernel blob is measured and loaded. RTMR[1] is therefore the plain Authenticode
hash of the `bzImage` listed in `sha256sum.txt`, and the verifier needs nothing
from the host to predict it -- not a QEMU version, not a memory size.

Normalizing to QEMU's layout rather than to zeros keeps an earlier release able
to verify these images: `dstack-mr` computes that layout for an image that does
not declare the flag, so a KMS that predates the declaration can still verify a
guest booted on a QEMU that no longer patches the header, and a root-key
handover does not have to bypass image verification. Recomputing it needs the
guest RAM size, which limits such a verifier to guests with exactly 2 GiB or at
least 2816 MiB.

Images built before this landed keep their original behavior: their firmware
does not normalize, so their digest still covers QEMU's rewritten copy. Which
of the two applies is declared by the image itself -- `kernel_header_normalized`,
recorded in `metadata.json` for the image-download path and mirrored into the
measurement document for the no-image-download path -- so it is never something
the host gets to choose.

Both carriers are bound to `os_image_hash`. `sha256sum.txt` hashes to
`os_image_hash`, a downloaded image is checked file by file against it, and the
measurement document is one of its entries.

This matters because everything the host declares about its own VM is
untrusted. A knob the verifier has to consult is a knob the host can lie about;
here there is no knob. It also removes a class of correct-but-rejected
deployments, since the previous QEMU-patched digest varied with guest RAM and
was only reproducible at specific memory sizes.

What is written is one fixed header -- the one QEMU <= 10.1 in fact wrote for
these kernels -- and not a reimplementation of QEMU's loader. Every field
written is one QEMU fills in as boot loader; all but one are typed `write` in
`Documentation/arch/x86/boot.rst`, which the boot loader supplies and the
kernel has no value for. The exception is `loadflags`, typed
`modify (obligatory)`, of which only the `CAN_USE_HEAP` bit is set, a bit the
protocol assigns to the boot loader. Fields that carry real kernel-supplied
values are left as the kernel built them.

### TCB status is surfaced, not gated, during verification

dstack's `validate_tcb` does not reject a quote based on its TCB status string (`UpToDate`, `OutOfDate`, `ConfigurationNeeded`, `SWHardeningNeeded`, ...). It only enforces hard invariants: debug mode must be off, and the SEAM/service-TD measurements must be well-formed. The verified report carries the `status` field through to the caller.

This is deliberate: whether a non-current TCB (e.g. `OutOfDate`) is acceptable is a **policy decision that belongs downstream**, not in the verification primitive. Different deployments have different risk tolerances, so the verifier surfaces the status and lets the consuming policy decide. The "TCB status is up-to-date" item in the verification checklist above is exactly such a downstream policy check.

The one case dstack does not leave to downstream is a genuinely invalid TCB: `dcap-qvl` rejects `Revoked` outright (its `is_valid()` returns false only for `Revoked`), so a revoked TCB never reaches the policy layer in the first place.

> **Future work:** this will be refactored toward a grace-period model, where an out-of-date TCB is accepted for a bounded window after a new TCB level is published rather than being a binary downstream decision.

### `report_data` domain tags are a parsing convention, not a capability

Any container can choose `report_data` outright: `GetQuote` and `Attest` take up to 64 bytes verbatim, and the legacy `Tappd.TdxQuote` maps a `prefix` to a custom tag. So an app can obtain a quote whose `report_data` is `sha512("ratls-cert:" || K)` for a key *K* it does not hold. The tags only let a verifier parse `report_data` unambiguously; they are not an authorization boundary:

- The identity in the quote (`app_id`, `compose_hash`, `instance_id`, MRs) comes from the system-owned RTMR3 log, so a minted quote always names the CVM that minted it.
- Every dstack consumer that reads `ratls-cert:` as key possession also makes the peer use the key: `ra-rpc` checks it against the public key of a completed TLS handshake, and the KMS verifies the CSR signature first.

A relying party must do the same: treat such a quote as evidence that the named CVM asked for the binding, not that anyone holds *K*, unless it is tied to a live handshake or a signature by *K*.

### Development modes are auditable, not production-safe

dstack keeps several development switches as runtime or on-chain configuration rather than Cargo feature flags. Examples include KMS `attest_rpc_cert = false`, KMS `auth_api.type = "dev"`, and KMS contract `gateway_app_id = "any"`. These settings exist for local development and integration tests, not for production deployments.

This is intentional. Runtime configuration that affects the trust boundary is visible in attestation measurements or public contract state. Cargo feature gates are not automatically more auditable because feature unification can enable a feature through a dependency graph, and the resulting runtime behavior is not represented as a measured deployment setting.

This argument has a limit, and it is worth stating because it is what keeps the list short. A switch qualifies only if the trust decision still happens and is merely recorded as a measured setting. A switch that decides *whether* attestation happens at all does not qualify: there is then no measurement to audit, because the thing that would have produced it was skipped. Gateway `core.debug.insecure_skip_attestation` was such a switch -- it turned off both the peer identity check on WaveKV sync and the gateway's own app id lookup -- and it was removed rather than documented.

Production verifiers should reject deployments that use these development settings. Operators should treat them the same way they treat debug-mode TEE quotes: useful for testing, invalid for production trust.

### `requireTcbUpToDate` does not gate AWS NitroTPM

NitroTPM attestations carry no TCB version or advisories, so the verifier reports `tcb_status = "UpToDate"` for every verified NitroTPM attestation, and `DstackApp.requireTcbUpToDate` always passes on it. `IAppAuth.AppBootInfo` has no `teeVariant`, so an app owner cannot exclude the platform on-chain; the only gate is the KMS-local `aws_nitro_tpm_key_release` (off by default).

### KMS mTLS is route-enforced for sensitive operations

The KMS Rocket TLS listener permits connections without a client certificate because some bootstrap and public metadata endpoints must be reachable before a client has an RA-TLS certificate. A certificate that is presented must carry an attestation, but the issuer that signed it is not checked and is not the authorization boundary for key material.

App key release and KMS key handover require verified caller attestation from the RA-TLS client certificate. Certificate signing verifies the CSR signature and the attestation embedded in the CSR before signing.

The unauthenticated or non-client-certificate surface includes bootstrap, env-encryption public-key retrieval, metadata, health, and metrics behavior documented for operators. Clients create self-issued certificates locally. The temporary-CA RPC and its public key material remain available for legacy clients. Guest key retrieval verifies the actual response connection's attestation and checks that the returned CA signed its RPC certificate. Provider pins and launch measurement continue to bind the selected KMS root identity; attestation alone does not authorize an arbitrary CVM as the expected KMS.

KMS-to-KMS root-key handover is served by `Admin.GetKmsKey` on the authenticated
admin listener, which additionally requires a verified RA-TLS client certificate.
The legacy public `KMS.GetKmsKey` is off by default and is served only when
`core.onboard.public_key_handover = true` is set explicitly.

## Limitations

### Attestation proves identity, not correctness

Attestation proves which code is running, not that the code is bug-free. It proves the environment is isolated, not that your application handles secrets correctly. You still need to audit your application code and follow secure development practices.

### Environment variables need application-layer authentication

Encrypted environment variables prevent the host from reading your secrets. However, the host can replace encrypted values with different ones. Your application should verify authenticity using patterns like LAUNCH_TOKEN. See [security-best-practices.md](./security-best-practices.md) for details.

### `pre_launch_script` is not a launch gate

`pre_launch_script` runs after dockerd. Before guest OS 0.6.9, a container with a Docker restart policy can be running before it executes — always with `restart: always`, and after any unclean stop with `restart: unless-stopped`. Later images hold the app's compose containers back until the script has run, but only as best effort. Attestation still binds the script contents, but not the order. Use `init_script`, which runs before dockerd on every boot, for anything that must precede application code. See [security-best-practices.md](./security-best-practices.md#security-semantics-must-not-depend-on-pre_launch_script-running-first) for the failure modes and auditor guidance.

### KMS root key security

All keys derive from the KMS root key, which is protected by TEE isolation. Like all TEE-based systems, a TEE compromise could expose the root key. We are developing MPC-based KMS where the root key is distributed across multiple parties, eliminating this single point of failure.

## Further Reading

For production deployment guidance, see [security-best-practices.md](./security-best-practices.md). For smart contract authorization details, see [onchain-governance.md](../onchain-governance.md). For technical details about CVM boundaries and APIs, see [cvm-boundaries.md](./cvm-boundaries.md).
