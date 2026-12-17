// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use std::{io::Cursor, path::Path};

use or_panic::ResultOrPanic;
use scale::{Decode, Encode};
use serde::{Deserialize, Serialize};
use serde_human_bytes as hex_bytes;
use size_parser::human_size;

/// Bound event-log growth and MrConfigV3 size while supporting independent
/// infrastructure-provider initialization stages.
pub const MAX_INIT_SCRIPTS: usize = 5;

pub mod authorization;

pub mod init_script_hashes {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use serde_human_bytes::ByteBuf;

    pub fn serialize<S>(values: &[Vec<u8>], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        values
            .iter()
            .cloned()
            .map(ByteBuf::from)
            .collect::<Vec<_>>()
            .serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let values = Vec::<ByteBuf>::deserialize(deserializer)?;
        if values.len() > super::MAX_INIT_SCRIPTS {
            return Err(serde::de::Error::custom(format!(
                "init_script_hashes supports at most {} hashes",
                super::MAX_INIT_SCRIPTS
            )));
        }
        if values.iter().any(|value| value.len() != 32) {
            return Err(serde::de::Error::custom(
                "each init_script_hash must be 32 bytes",
            ));
        }
        Ok(values.into_iter().map(ByteBuf::into_vec).collect())
    }

    pub mod option {
        use serde::{Deserialize, Deserializer, Serialize, Serializer};
        use serde_human_bytes::ByteBuf;

        pub fn serialize<S>(values: &Option<Vec<Vec<u8>>>, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            values
                .as_ref()
                .map(|values| {
                    values
                        .iter()
                        .cloned()
                        .map(ByteBuf::from)
                        .collect::<Vec<_>>()
                })
                .serialize(serializer)
        }

        pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<Vec<u8>>>, D::Error>
        where
            D: Deserializer<'de>,
        {
            Option::<Vec<ByteBuf>>::deserialize(deserializer)?
                .map(|values| {
                    if values.len() > super::super::MAX_INIT_SCRIPTS {
                        return Err(serde::de::Error::custom(format!(
                            "init_script_hashes supports at most {} hashes",
                            super::super::MAX_INIT_SCRIPTS
                        )));
                    }
                    if values.iter().any(|value| value.len() != 32) {
                        return Err(serde::de::Error::custom(
                            "each init_script_hash must be 32 bytes",
                        ));
                    }
                    Ok(values.into_iter().map(ByteBuf::into_vec).collect())
                })
                .transpose()
        }
    }
}

/// Identifies which OVMF flavour the guest image was built with.
///
/// Only the pre-202505 OVMF measurement layout is supported.
#[derive(Deserialize, Serialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum OvmfVariant {
    /// Pre-202505 OVMF (13 RTMR[0] events).
    #[default]
    Pre202505,
}

impl OvmfVariant {
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Pre202505 => 0,
        }
    }

    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Pre202505),
            _ => None,
        }
    }
}

/// Records which TDX attestation/hash scheme the VMM resolved for this boot
/// (used by KMS's own key-release check and by the guest's fail-closed
/// `requirements.tdx_measure_acpi_tables` gate). It does not restrict what a
/// verifier can do: the guest's event log always retains the RTMR0 ACPI
/// digest events and `vm_config.tdx_measurement` is attached whenever the
/// image provides it, regardless of this flag, so any verifier can
/// independently pick `Legacy` or `Lite` verification for the same
/// attestation by supplying its own vm_config.
///
/// `Legacy` recomputes the full TDX launch measurement using the
/// image/QEMU-derived path (`vm_config.os_image_hash` is `digest.txt`, i.e.
/// `sha256(sha256sum.txt)`).
///
/// `Lite` recomputes measurements from `vm_config.tdx_measurement`
/// (`sha256sum.txt` plus the TDX measurement CBOR file) and the event log's
/// ACPI digests, without downloading the image or running QEMU. The
/// attestation quote remains the existing `DstackTdx` in both cases.
#[derive(Deserialize, Serialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum TdxAttestationVariant {
    #[default]
    Legacy,
    Lite,
}

impl TdxAttestationVariant {
    pub fn is_legacy(&self) -> bool {
        matches!(self, Self::Legacy)
    }

    pub fn is_lite(&self) -> bool {
        matches!(self, Self::Lite)
    }
}

/// Event log version controlling the digest format.
///
/// Using an enum ensures exhaustive matching — adding a new version
/// forces all match sites to be updated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EventLogVersion {
    /// Legacy binary digest: `SHA384(event_type_le || ":" || name || ":" || payload)`
    #[default]
    V1,
    /// JSON canonical digest (JCS RFC 8785), hashed as canonical JSON bytes:
    /// `SHA384({"name":"...","payload":"hex...","type":134217729})`
    V2,
}

impl EventLogVersion {
    pub fn is_v1(&self) -> bool {
        matches!(self, Self::V1)
    }

    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(EventLogVersion::V1),
            2 => Some(EventLogVersion::V2),
            _ => None,
        }
    }
}

impl Serialize for EventLogVersion {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            EventLogVersion::V1 => serializer.serialize_u32(1),
            EventLogVersion::V2 => serializer.serialize_u32(2),
        }
    }
}

impl<'de> Deserialize<'de> for EventLogVersion {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = u32::deserialize(deserializer)?;
        EventLogVersion::from_u32(v)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown event log version: {v}")))
    }
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct AppCompose {
    #[serde(deserialize_with = "deserialize_manifest_version")]
    pub manifest_version: String,
    pub name: String,
    // Deprecated
    #[serde(default)]
    pub features: Vec<String>,
    pub runner: String,
    /// containerd snapshotter used by the `nerdctl-compose` runner.
    /// The field is invalid for other runners.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshotter: Option<ContainerSnapshotter>,
    #[serde(default)]
    pub docker_compose_file: Option<String>,
    /// Bash scripts executed before the application runner starts.
    ///
    /// A single string is accepted for backward compatibility and is treated
    /// as a one-element list.
    #[serde(
        default,
        deserialize_with = "deserialize_init_scripts",
        serialize_with = "serialize_init_scripts",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub init_script: Vec<String>,
    #[serde(default)]
    pub public_logs: bool,
    #[serde(default)]
    pub public_sysinfo: bool,
    #[serde(default = "default_true")]
    pub public_tcbinfo: bool,
    #[serde(default)]
    pub kms_enabled: bool,
    #[serde(
        deserialize_with = "deserialize_gateway_enabled",
        serialize_with = "serialize_gateway_enabled",
        flatten
    )]
    pub gateway_enabled: bool,
    #[serde(default)]
    pub local_key_provider_enabled: bool,
    #[serde(default)]
    pub key_provider: Option<KeyProviderKind>,
    #[serde(default, with = "hex_bytes")]
    pub key_provider_id: Vec<u8>,
    #[serde(default)]
    pub allowed_envs: Vec<String>,
    #[serde(default)]
    pub no_instance_id: bool,
    #[serde(default = "default_true")]
    pub secure_time: bool,
    #[serde(default)]
    pub storage_fs: Option<String>,
    /// Return unused data-disk blocks to the host. Disable this when leaking
    /// filesystem allocation and deletion patterns is unacceptable.
    #[serde(default = "default_true")]
    pub storage_discard: bool,
    #[serde(default, with = "human_size")]
    pub swap_size: u64,
    #[serde(default, skip_serializing_if = "EventLogVersion::is_v1")]
    pub event_log_version: EventLogVersion,
    /// Per-port policy consumed by the gateway (PROXY protocol opt-in,
    /// optional port whitelist).
    #[serde(default)]
    pub port_policy: PortPolicy,
    /// Guest-side requirements enforced by guests that understand this field.
    ///
    /// Use manifest_version "3" (string) when setting this field so older
    /// guests, which only accept numeric manifest versions, fail closed instead
    /// of silently ignoring the requirements.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirements: Option<Requirements>,
    /// Read-only, dm-verity-protected volumes pre-seeded into the CVM. Each
    /// `verity_root` is measured (it is part of these compose bytes), so the
    /// guest only mounts content matching the attested app. See
    /// docs/verity-volumes.md.
    #[serde(default)]
    pub verity_volumes: Vec<VerityVolume>,
}

fn deserialize_init_scripts<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum InitScripts {
        One(String),
        Many(Vec<String>),
    }

    let scripts = match Option::<InitScripts>::deserialize(deserializer)? {
        None => Vec::new(),
        Some(InitScripts::One(script)) => vec![script],
        Some(InitScripts::Many(scripts)) => scripts,
    };
    if scripts.len() > MAX_INIT_SCRIPTS {
        return Err(serde::de::Error::custom(format!(
            "init_script supports at most {MAX_INIT_SCRIPTS} scripts"
        )));
    }
    Ok(scripts)
}

fn serialize_init_scripts<S>(scripts: &[String], serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    if let [script] = scripts {
        serializer.serialize_str(script)
    } else {
        scripts.serialize(serializer)
    }
}

/// A pre-baked, read-only dm-verity volume attached to the CVM.
#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct VerityVolume {
    /// Bare image file name resolved by the VMM under `cvm.volumes_dir`.
    pub source: String,
    /// dm-verity root hash (hex): the volume's content identity and integrity
    /// check. The guest matches attached devices against it.
    #[serde(with = "hex_bytes")]
    pub verity_root: [u8; 32],
    /// Absolute path where the volume's filesystem is mounted.
    #[serde(deserialize_with = "deserialize_absolute_path")]
    pub target: std::path::PathBuf,
}

/// Reject ambiguous mount declarations before any disk is attached or
/// activated. The same root may intentionally be mounted at multiple targets,
/// but a target can only be owned by one volume.
pub fn validate_verity_volumes(volumes: &[VerityVolume]) -> Result<(), String> {
    let mut targets = std::collections::HashSet::new();
    for volume in volumes {
        if !targets.insert(&volume.target) {
            return Err(format!(
                "duplicate verity volume target {}",
                volume.target.display()
            ));
        }
    }
    Ok(())
}

fn deserialize_absolute_path<'de, D>(deserializer: D) -> Result<std::path::PathBuf, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    let path = std::path::PathBuf::from(&value);
    if !path.is_absolute() {
        return Err(serde::de::Error::custom(format!(
            "volume target must be an absolute path, got '{value}'"
        )));
    }
    Ok(path)
}

#[cfg(test)]
mod verity_volume_tests {
    use super::{validate_verity_volumes, VerityVolume};

    fn volume(root: u8, target: &str) -> VerityVolume {
        VerityVolume {
            source: format!("{root}.img"),
            verity_root: [root; 32],
            target: target.into(),
        }
    }

    #[test]
    fn allows_duplicate_roots_but_rejects_duplicate_targets() {
        validate_verity_volumes(&[volume(1, "/a"), volume(1, "/b")]).unwrap();
        assert!(validate_verity_volumes(&[volume(1, "/a"), volume(2, "/a")])
            .unwrap_err()
            .contains("duplicate verity volume target"));
        validate_verity_volumes(&[volume(1, "/a"), volume(2, "/b")]).unwrap();
    }
}

#[derive(Deserialize, Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ContainerSnapshotter {
    Overlayfs,
    Stargz,
}

/// Canonical source for the policy used when `requirements.gpu_policy` is
/// absent. Both typed defaults and measurement are derived from this JSON.
pub const DEFAULT_GPU_POLICY: &str = "{}";

/// Path containing the complete output of the NVIDIA GPU attestation command.
pub const GPU_ATTESTATION_OUTPUT: &str = "/run/nvidia-gpu-attestation/attestation.out";

/// Computes the SHA-256 digest of the JCS-canonicalized raw
/// `requirements.gpu_policy` JSON value. An absent policy is equivalent to
/// the default empty object.
pub fn gpu_policy_hash(compose_json: &[u8]) -> Result<[u8; 32], serde_json::Error> {
    use sha2::{Digest, Sha256};

    let compose: serde_json::Value = serde_json::from_slice(compose_json)?;
    let default_policy: serde_json::Value = serde_json::from_str(DEFAULT_GPU_POLICY)?;
    let policy = compose
        .pointer("/requirements/gpu_policy")
        .unwrap_or(&default_policy);
    let canonical = serde_jcs::to_vec(policy)?;
    Ok(Sha256::digest(canonical).into())
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GpuPolicy {
    /// Whether an attached GPU must pass local TEE attestation before the
    /// guest continues booting. Defaults to true.
    #[serde(default = "default_true")]
    pub attest_gpu: bool,
    /// Optional Rego v0 policy evaluated against NVIDIA nvattest's `claims`
    /// array. It must define the boolean rule `data.policy.nv_match`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rego: Option<String>,
    /// Skip the NVML DevTools check. Defaults to false. A DevTools GPU still
    /// fails attestation because DevTools changes its signed measurements.
    #[serde(default)]
    pub allow_devtools: bool,
    /// Permit claims whose GPU attestation debug status is `enabled`. Defaults
    /// to false. No effect with current nvattest, which reports `disabled`
    /// whenever `measres` is `success`.
    #[serde(default)]
    pub allow_debug: bool,
    /// Permit claims that do not assert GPU secure boot. Defaults to false.
    /// No effect with current nvattest, which asserts it whenever `measres`
    /// is `success`.
    #[serde(default)]
    pub allow_insecure_boot: bool,
}

impl Default for GpuPolicy {
    fn default() -> Self {
        serde_json::from_str(DEFAULT_GPU_POLICY)
            .or_panic("DEFAULT_GPU_POLICY must be a valid GPU policy")
    }
}

impl GpuPolicy {
    /// Returns true when no application-specific GPU policy setting is set.
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }
}

#[derive(Deserialize, Serialize, Debug, Clone, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Requirements {
    /// Allowed attestation platforms. Omitted means any supported platform;
    /// an explicit empty list means no platform is allowed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platforms: Option<Vec<String>>,
    /// TDX-only ACPI table measurement requirement. When set, this overrides
    /// the VMM-side TDX lite attestation policy: `true` requires legacy mode
    /// with ACPI tables measured, while `false` requires lite mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tdx_measure_acpi_tables: Option<bool>,
    /// Hex digest of the launch token carried in `user_config` at JSON path
    /// `dstack.launch_token`, computed as
    /// `sha256("dstack-launch-token/v1:" || token)` (see
    /// [`launch_token_hash`]). When set, guests fail closed before key
    /// provisioning unless the token hashes to this value; when absent,
    /// `user_config` is not parsed at all.
    ///
    /// This hash is public, so the token must not be guessable: guests reject
    /// tokens shorter than 32 bytes, and deployers should use a random token
    /// (e.g. 32 random alphanumeric characters).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub launch_token_hash: Option<String>,
    /// Application GPU policy applied before key provisioning. An omitted
    /// field is parsed and measured as the default empty policy `{}`.
    ///
    /// Its original JSON value is JCS-canonicalized and its SHA-256 digest is
    /// emitted as the `gpu-policy-hash` launch event immediately after
    /// `compose-hash`. When the field is absent, `{}` is measured. An explicitly
    /// present default-valued field remains part of the raw measurement.
    /// Rego receives an empty claims array when no GPU attestation is produced,
    /// allowing applications to enforce an expected GPU count.
    #[serde(default, skip_serializing_if = "GpuPolicy::is_default")]
    pub gpu_policy: GpuPolicy,
    /// Whether the gateway should gate this app's traffic on its health, i.e.
    /// hold an instance out of its app's load-balancing rotation until the
    /// guest agent reports that the app is serving.
    ///
    /// Opt-in, and deliberately placed under `requirements` rather than at the
    /// top level of `app-compose.json`: `Requirements` is `deny_unknown_fields`
    /// and is itself gated behind `manifest_version >= 3`, so a deployment that
    /// asks for health gating cannot land on a guest image that would silently
    /// ignore it. An app that never sets this registers as "do not poll me" and
    /// is routed to exactly as it was before this feature existed.
    ///
    /// Two flat fields rather than one nested object, and not because flat is
    /// prettier. Every SDK has to reproduce this structure byte for byte to
    /// compute the compose hash that gets whitelisted on chain, and a nested
    /// object is where they drift: Go's `HealthCheck` had no passthrough for
    /// fields it did not know and would have hashed them away silently, while
    /// Python's `Requirements.from_dict` did not reconstruct the object at all
    /// and raised on any round trip. Scalars under a `deny_unknown_fields`
    /// parent have neither failure mode.
    #[serde(default, skip_serializing_if = "is_false")]
    pub health_check: bool,
    /// Absolute path to a file the app writes its own verdict into.
    ///
    /// Two lines, in order:
    ///
    /// ```text
    /// healthy
    /// 1771234567
    /// ```
    ///
    /// Line 1 is `healthy` or `unhealthy` (case-insensitive). Line 2 is the
    /// unix timestamp, in seconds, at which the app wrote the file. The
    /// timestamp is not decoration: a file older than
    /// [`HEALTH_FILE_MAX_AGE_SECS`] counts as unhealthy, which is what turns a
    /// wedged app -- still running, no longer updating anything -- into a
    /// verdict instead of a stale `healthy` that never expires. Refresh it at
    /// least twice per that window.
    ///
    /// When this is absent the agent falls back to the container runtime:
    /// every container that declares a Compose `healthcheck` must be running
    /// and healthy. That default needs nothing from the app, but it can only
    /// see what the runtime sees; a file gives the app the last word.
    ///
    /// `Option`, not `String`. An empty path and an absent one have to stay
    /// distinguishable, because Go's `omitempty` cannot tell them apart and
    /// would hash `""` differently from the other SDKs -- on a digest that goes
    /// on chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_status_file: Option<String>,
    /// Start every boot with an empty data disk. The guest formats the data
    /// disk before any app code runs, discarding what earlier boots left on it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub ephemeral_data_disk: bool,
    /// Let the guest re-key a data disk left at older KMS key epochs instead
    /// of refusing to boot on it. Strongly discouraged: re-keying keeps the
    /// volume key, which the old root and any copy of the old LUKS header
    /// reveal, so whoever holds them can read and modify the disk for good.
    #[serde(default, skip_serializing_if = "is_false")]
    pub unsafe_allow_disk_migration: bool,
}

impl Requirements {
    pub fn is_empty(&self) -> bool {
        self.platforms.is_none()
            && self.tdx_measure_acpi_tables.is_none()
            && self.launch_token_hash.is_none()
            && self.gpu_policy.is_default()
            && !self.health_check
            && self.health_status_file.is_none()
            && !self.ephemeral_data_disk
            && !self.unsafe_allow_disk_migration
    }
}

/// Make a string that came from an untrusted party safe to put in a log line,
/// and bound its length.
///
/// Both ends of the health path need this and neither can rely on the other:
/// the guest agent sanitizes what an app wrote before reporting it, and the
/// gateway sanitizes what a guest agent reported before logging it, because a
/// guest agent is exactly the party the gateway does not trust.
///
/// "Unsafe" is wider than [`char::is_control`], which is only Unicode category
/// Cc. It misses two families that do the same damage:
///
/// - `U+2028` LINE SEPARATOR and `U+2029` PARAGRAPH SEPARATOR, which many log
///   viewers -- and every JavaScript or JSON consumer downstream of one --
///   treat as a line break. That is the log-forging that stripping `\n` was
///   meant to prevent.
/// - The bidirectional formatting characters (`U+202A`..`U+202E`,
///   `U+2066`..`U+2069`, `U+200E`, `U+200F`) and `U+FEFF`. `U+202E` reverses
///   the rendering of everything after it, so an attacker controls how the
///   rest of the line reads in a terminal without controlling its bytes.
///
/// Truncation is by bytes, and it says so when it happens: a bound that
/// silently cuts a reason is worse than a short one, because the reader cannot
/// tell a complete message from a clipped one.
pub fn sanitize_for_log(text: &str, max_bytes: usize) -> String {
    const MARKER: &str = "... (truncated)";
    let mut cleaned = String::with_capacity(text.len().min(max_bytes));
    let mut truncated = false;
    for ch in text.chars() {
        let ch = if is_unsafe_to_log(ch) { ' ' } else { ch };
        if cleaned.len() + ch.len_utf8() > max_bytes {
            truncated = true;
            break;
        }
        cleaned.push(ch);
    }
    if truncated {
        cleaned.push_str(MARKER);
    }
    cleaned
}

/// Whether a character must not survive into a log line. See
/// [`sanitize_for_log`].
fn is_unsafe_to_log(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{2028}'
                | '\u{2029}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// How old a `health_status_file` may be before it is read as unhealthy.
///
/// Fixed rather than configurable: this is a liveness bound, and an app that
/// wants a longer one is asking for its own failures to take longer to notice.
pub const HEALTH_FILE_MAX_AGE_SECS: u64 = 60;

/// Domain-separation prefix for [`launch_token_hash`]. It keeps the digest
/// distinct from a plain `sha256(token)` (as used by the legacy app-layer
/// top-level `launch_token_hash` convention) and from generic precomputed
/// tables.
pub const LAUNCH_TOKEN_HASH_DOMAIN: &str = "dstack-launch-token/v1:";

/// Canonical `requirements.launch_token_hash` digest of a launch token:
/// `sha256("dstack-launch-token/v1:" || token)`.
///
/// Shell equivalent: `printf 'dstack-launch-token/v1:%s' "$TOKEN" | sha256sum`.
pub fn launch_token_hash(token: &str) -> [u8; 32] {
    let mut data = Vec::with_capacity(LAUNCH_TOKEN_HASH_DOMAIN.len() + token.len());
    data.extend_from_slice(LAUNCH_TOKEN_HASH_DOMAIN.as_bytes());
    data.extend_from_slice(token.as_bytes());
    sha256(&data)
}

fn deserialize_manifest_version<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct ManifestVersionVisitor;

    impl<'de> serde::de::Visitor<'de> for ManifestVersionVisitor {
        type Value = String;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a string manifest version, or legacy numeric 1/2")
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            parse_manifest_version_string(value).map_err(E::custom)
        }

        fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            self.visit_str(&value)
        }

        fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            match value {
                1 | 2 => Ok(value.to_string()),
                _ => Err(E::custom(
                    "numeric manifest_version is only supported for legacy versions 1 and 2; use a string for newer versions",
                )),
            }
        }

        fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            let value = u64::try_from(value)
                .map_err(|_| E::custom("manifest_version must be a positive integer"))?;
            self.visit_u64(value)
        }
    }

    deserializer.deserialize_any(ManifestVersionVisitor)
}

fn parse_manifest_version_string(value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("manifest_version must not be empty".to_string());
    }
    let parsed = value.parse::<u32>().map_err(|_| {
        format!("manifest_version must be a positive integer string, got {value:?}")
    })?;
    if parsed == 0 {
        return Err("manifest_version must be greater than 0".to_string());
    }
    if parsed.to_string() != value {
        return Err(format!(
            "manifest_version must be a canonical integer string, got {value:?}"
        ));
    }
    Ok(parsed.to_string())
}

#[derive(Deserialize, Serialize, Debug, Clone, Default)]
pub struct PortPolicy {
    /// Per-port attributes (PROXY protocol opt-in, etc.).
    #[serde(default)]
    pub ports: Vec<PortAttrs>,
    /// When true, the gateway only forwards traffic to ports listed in `ports`.
    /// All other ports are rejected at TCP-accept time.
    #[serde(default)]
    pub restrict_mode: bool,
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct PortAttrs {
    pub port: u16,
    /// Whether the gateway should send a PROXY protocol header on outbound
    /// connections to this port.
    #[serde(default)]
    pub pp: bool,
}

fn default_true() -> bool {
    true
}

fn deserialize_gateway_enabled<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    struct GatewayEnabled {
        #[serde(default)]
        gateway_enabled: bool,
        #[serde(default)]
        tproxy_enabled: bool,
    }
    let value = GatewayEnabled::deserialize(deserializer)?;
    Ok(value.gateway_enabled || value.tproxy_enabled)
}

fn serialize_gateway_enabled<S>(enabled: &bool, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    #[derive(Serialize)]
    struct GatewayEnabled {
        gateway_enabled: bool,
    }

    GatewayEnabled {
        gateway_enabled: *enabled,
    }
    .serialize(serializer)
}

#[derive(Deserialize, Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KeyProviderKind {
    None,
    Kms,
    Local,
    Tpm,
    #[serde(rename = "sev-snp")]
    SevSnp,
    #[serde(rename = "tdx-seal")]
    TdxSeal,
}

/// Instance identity and public recovery metadata shared by the VMM and guest.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct InstanceInfo {
    #[serde(default, with = "hex_bytes")]
    pub instance_id_seed: Vec<u8>,
    #[serde(default, with = "hex_bytes")]
    pub instance_id: Vec<u8>,
    #[serde(default, with = "hex_bytes")]
    pub app_id: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snp_sealing: Option<SnpSealingParameters>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx_sealing: Option<TdxSealingParameters>,
}

/// Public parameters needed to reproduce the SNP sealing seed after a restart.
/// Version 1 fixes the root, guest fields, VMPL, and guest SVN in the provider.
#[serde_with::serde_as]
#[derive(Deserialize, Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SnpSealingParameters {
    pub version: u32,
    // A string preserves all 64 bits through JSON consumers using IEEE doubles.
    #[serde_as(as = "serde_with::DisplayFromStr")]
    pub tcb_version: u64,
}

/// Public parameters needed to reproduce the TDX sealing seed after a restart.
/// Version 1 fixes the key policy, masks and salt in the provider.
#[derive(Deserialize, Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TdxSealingParameters {
    pub version: u32,
    #[serde(with = "hex_bytes")]
    pub cpusvn: [u8; 16],
    #[serde(with = "hex_bytes")]
    pub tee_tcb_svn: [u8; 16],
}

impl KeyProviderKind {
    /// Stable name used in measurements and key-provider events.
    pub fn measurement_name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Local => "local-sgx",
            Self::Kms => "kms",
            Self::Tpm => "tpm",
            Self::SevSnp => "sev-snp",
            Self::TdxSeal => "tdx-seal",
        }
    }

    pub fn is_none(&self) -> bool {
        matches!(self, KeyProviderKind::None)
    }

    pub fn is_kms(&self) -> bool {
        matches!(self, KeyProviderKind::Kms)
    }

    pub fn is_tpm(&self) -> bool {
        matches!(self, KeyProviderKind::Tpm)
    }
}

#[derive(Deserialize, Serialize, Debug, Default, Clone)]
pub struct DockerConfig {
    /// The URL of the Docker registry.
    pub registry: Option<String>,
    /// The username of the registry account.
    pub username: Option<String>,
    /// The key of the encrypted environment variables for registry account token.
    pub token_key: Option<String>,
}

impl AppCompose {
    pub fn manifest_version_u32(&self) -> Option<u32> {
        self.manifest_version.parse().ok()
    }

    pub fn feature_enabled(&self, feature: &str) -> bool {
        self.features.contains(&feature.to_string())
    }

    pub fn gateway_enabled(&self) -> bool {
        self.gateway_enabled || self.feature_enabled("tproxy-net")
    }

    pub fn kms_enabled(&self) -> bool {
        self.key_provider().is_kms()
    }

    pub fn ephemeral_data_disk(&self) -> bool {
        self.requirements
            .as_ref()
            .is_some_and(|requirements| requirements.ephemeral_data_disk)
    }

    pub fn unsafe_allow_disk_migration(&self) -> bool {
        self.requirements
            .as_ref()
            .is_some_and(|requirements| requirements.unsafe_allow_disk_migration)
    }

    pub fn key_provider(&self) -> KeyProviderKind {
        match self.key_provider {
            Some(p) => p,
            None => {
                if self.kms_enabled {
                    KeyProviderKind::Kms
                } else if self.local_key_provider_enabled {
                    KeyProviderKind::Local
                } else {
                    KeyProviderKind::None
                }
            }
        }
    }
}

#[cfg(test)]
mod app_compose_tests {
    use super::*;

    fn parse_compose(manifest_version: serde_json::Value) -> serde_json::Result<AppCompose> {
        serde_json::from_value(serde_json::json!({
            "manifest_version": manifest_version,
            "name": "test",
            "runner": "docker-compose"
        }))
    }

    #[test]
    fn storage_discard_defaults_on_and_can_be_disabled() {
        assert!(parse_compose(serde_json::json!(2)).unwrap().storage_discard);

        let compose: AppCompose = serde_json::from_value(serde_json::json!({
            "manifest_version": 2,
            "name": "test",
            "runner": "docker-compose",
            "storage_discard": false
        }))
        .unwrap();
        assert!(!compose.storage_discard);
    }

    #[test]
    fn init_script_accepts_string_array_and_null() {
        assert!(parse_compose(serde_json::json!(2))
            .unwrap()
            .init_script
            .is_empty());

        let single: AppCompose = serde_json::from_value(serde_json::json!({
            "manifest_version": 2,
            "name": "test",
            "runner": "docker-compose",
            "init_script": "echo one"
        }))
        .unwrap();
        assert_eq!(single.init_script, ["echo one"]);
        assert_eq!(
            serde_json::to_value(&single).unwrap()["init_script"],
            "echo one"
        );

        let multiple: AppCompose = serde_json::from_value(serde_json::json!({
            "manifest_version": 2,
            "name": "test",
            "runner": "docker-compose",
            "init_script": ["echo one", "echo two"]
        }))
        .unwrap();
        assert_eq!(multiple.init_script, ["echo one", "echo two"]);
        assert_eq!(
            serde_json::to_value(&multiple).unwrap()["init_script"],
            serde_json::json!(["echo one", "echo two"])
        );

        let null: AppCompose = serde_json::from_value(serde_json::json!({
            "manifest_version": 2,
            "name": "test",
            "runner": "docker-compose",
            "init_script": null
        }))
        .unwrap();
        assert!(null.init_script.is_empty());
        assert!(serde_json::to_value(&null)
            .unwrap()
            .get("init_script")
            .is_none());

        assert!(serde_json::from_value::<AppCompose>(serde_json::json!({
            "manifest_version": 2,
            "name": "test",
            "runner": "docker-compose",
            "init_script": ["echo one", 2]
        }))
        .is_err());

        assert!(serde_json::from_value::<AppCompose>(serde_json::json!({
            "manifest_version": 2,
            "name": "test",
            "runner": "docker-compose",
            "init_script": ["1", "2", "3", "4", "5", "6"]
        }))
        .unwrap_err()
        .to_string()
        .contains("at most 5"));
    }

    #[test]
    fn manifest_version_accepts_string_versions() {
        let compose = parse_compose(serde_json::json!("3")).unwrap();
        assert_eq!(compose.manifest_version, "3");
        assert_eq!(compose.manifest_version_u32(), Some(3));
    }

    #[test]
    fn event_log_v1_is_omitted_but_v2_is_serialized() {
        #[derive(Serialize)]
        struct VersionField {
            #[serde(skip_serializing_if = "EventLogVersion::is_v1")]
            event_log_version: EventLogVersion,
        }

        let v1 = serde_json::to_value(VersionField {
            event_log_version: EventLogVersion::V1,
        })
        .unwrap();
        assert!(v1.get("event_log_version").is_none());

        let v2 = serde_json::to_value(VersionField {
            event_log_version: EventLogVersion::V2,
        })
        .unwrap();
        assert_eq!(v2["event_log_version"], 2);
    }

    #[test]
    fn parses_supported_container_snapshotters() {
        let compose: AppCompose = serde_json::from_value(serde_json::json!({
            "manifest_version": "3",
            "name": "test",
            "runner": "nerdctl-compose",
            "snapshotter": "stargz"
        }))
        .unwrap();
        assert_eq!(compose.snapshotter, Some(ContainerSnapshotter::Stargz));

        let invalid = serde_json::from_value::<AppCompose>(serde_json::json!({
            "manifest_version": "3",
            "name": "test",
            "runner": "nerdctl-compose",
            "snapshotter": "unknown"
        }));
        assert!(invalid.is_err());
    }

    #[test]
    fn manifest_version_accepts_legacy_numeric_1_and_2() {
        assert_eq!(
            parse_compose(serde_json::json!(1))
                .unwrap()
                .manifest_version,
            "1"
        );
        assert_eq!(
            parse_compose(serde_json::json!(2))
                .unwrap()
                .manifest_version,
            "2"
        );
    }

    #[test]
    fn manifest_version_rejects_new_numeric_versions() {
        let err = parse_compose(serde_json::json!(3)).unwrap_err();
        assert!(err.to_string().contains("legacy versions 1 and 2"));
    }

    #[test]
    fn manifest_version_rejects_invalid_numeric_values() {
        let err = parse_compose(serde_json::json!(0)).unwrap_err();
        assert!(err.to_string().contains("legacy versions 1 and 2"));
        let err = parse_compose(serde_json::json!(-1)).unwrap_err();
        assert!(err.to_string().contains("positive integer"));
        assert!(parse_compose(serde_json::json!(2.5)).is_err());
    }

    #[test]
    fn manifest_version_rejects_non_canonical_strings() {
        let err = parse_compose(serde_json::json!("0")).unwrap_err();
        assert!(err.to_string().contains("greater than 0"));
        let err = parse_compose(serde_json::json!("03")).unwrap_err();
        assert!(err.to_string().contains("canonical integer string"));
        let err = parse_compose(serde_json::json!("+3")).unwrap_err();
        assert!(err.to_string().contains("canonical integer string"));
        let err = parse_compose(serde_json::json!("")).unwrap_err();
        assert!(err.to_string().contains("must not be empty"));
        assert!(parse_compose(serde_json::json!("3.0")).is_err());
    }

    #[test]
    fn requirements_support_platforms_and_policies() {
        let compose: AppCompose = serde_json::from_value(serde_json::json!({
            "manifest_version": "3",
            "name": "test",
            "runner": "docker-compose",
            "requirements": {
                "platforms": ["dstack-gcp-tdx", "dstack-tdx"],
                "tdx_measure_acpi_tables": true,
                "launch_token_hash": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                "gpu_policy": {
                    "rego": "package policy\n\ndefault nv_match = false\n",
                    "allow_devtools": true,
                    "allow_debug": true,
                    "allow_insecure_boot": true
                }
            }
        }))
        .unwrap();
        let requirements = compose.requirements.as_ref().unwrap();
        assert_eq!(
            requirements.platforms,
            Some(vec!["dstack-gcp-tdx".to_string(), "dstack-tdx".to_string()])
        );
        assert_eq!(requirements.tdx_measure_acpi_tables, Some(true));
        assert_eq!(
            requirements.launch_token_hash.as_deref(),
            Some("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")
        );
        let gpu_policy = &requirements.gpu_policy;
        assert!(gpu_policy.attest_gpu);
        assert_eq!(
            gpu_policy.rego.as_deref(),
            Some("package policy\n\ndefault nv_match = false\n")
        );
        assert!(gpu_policy.allow_devtools);
        assert!(gpu_policy.allow_debug);
        assert!(gpu_policy.allow_insecure_boot);

        let err = serde_json::from_value::<AppCompose>(serde_json::json!({
            "manifest_version": "3",
            "name": "test",
            "runner": "docker-compose",
            "requirements": {
                "os_version": ">=0.6.1"
            }
        }))
        .unwrap_err();
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn requirements_distinguish_omitted_and_empty_platforms() {
        let omitted: AppCompose = serde_json::from_value(serde_json::json!({
            "manifest_version": "3",
            "name": "test",
            "runner": "docker-compose",
            "requirements": {}
        }))
        .unwrap();
        let requirements = omitted.requirements.as_ref().unwrap();
        assert_eq!(requirements.platforms, None);
        assert!(requirements.gpu_policy.is_default());
        assert!(requirements.is_empty());
        let serialized = serde_json::to_value(requirements).unwrap();
        assert!(serialized.get("gpu_policy").is_none());

        let explicit_empty: AppCompose = serde_json::from_value(serde_json::json!({
            "manifest_version": "3",
            "name": "test",
            "runner": "docker-compose",
            "requirements": {
                "platforms": []
            }
        }))
        .unwrap();
        let requirements = explicit_empty.requirements.as_ref().unwrap();
        assert_eq!(requirements.platforms, Some(vec![]));
        assert!(!requirements.is_empty());

        let acpi_tables: AppCompose = serde_json::from_value(serde_json::json!({
            "manifest_version": "3",
            "name": "test",
            "runner": "docker-compose",
            "requirements": {
                "tdx_measure_acpi_tables": false
            }
        }))
        .unwrap();
        let requirements = acpi_tables.requirements.as_ref().unwrap();
        assert_eq!(requirements.tdx_measure_acpi_tables, Some(false));
        assert!(!requirements.is_empty());

        let launch_token: AppCompose = serde_json::from_value(serde_json::json!({
            "manifest_version": "3",
            "name": "test",
            "runner": "docker-compose",
            "requirements": {
                "launch_token_hash": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
            }
        }))
        .unwrap();
        let requirements = launch_token.requirements.as_ref().unwrap();
        assert!(requirements.launch_token_hash.is_some());
        assert!(!requirements.is_empty());

        let gpu_policy: AppCompose = serde_json::from_value(serde_json::json!({
            "manifest_version": "3",
            "name": "test",
            "runner": "docker-compose",
            "requirements": {
                "gpu_policy": {
                    "rego": "package policy\n\ndefault nv_match = false\n"
                }
            }
        }))
        .unwrap();
        let requirements = gpu_policy.requirements.as_ref().unwrap();
        let gpu_policy = &requirements.gpu_policy;
        assert!(gpu_policy.attest_gpu);
        assert!(gpu_policy.rego.is_some());
        assert!(!gpu_policy.allow_devtools);
        assert!(!gpu_policy.allow_debug);
        assert!(!gpu_policy.allow_insecure_boot);
        assert!(!requirements.is_empty());

        let err = serde_json::from_value::<AppCompose>(serde_json::json!({
            "manifest_version": "3",
            "name": "test",
            "runner": "docker-compose",
            "requirements": {
                "gpu_policy": {
                    "rego": "package policy",
                    "allow_debugger": true
                }
            }
        }))
        .unwrap_err();
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn attest_gpu_defaults_to_true() {
        assert!(GpuPolicy::default().attest_gpu);

        let omitted: AppCompose = serde_json::from_value(serde_json::json!({
            "manifest_version": "3",
            "name": "test",
            "runner": "docker-compose",
            "requirements": {}
        }))
        .unwrap();
        let requirements = omitted.requirements.as_ref().unwrap();
        assert!(requirements.gpu_policy.attest_gpu);
        assert!(requirements.is_empty());

        let explicit_empty: AppCompose = serde_json::from_value(serde_json::json!({
            "manifest_version": "3",
            "name": "test",
            "runner": "docker-compose",
            "requirements": {
                "gpu_policy": {}
            }
        }))
        .unwrap();
        assert_eq!(
            explicit_empty.requirements.unwrap().gpu_policy,
            requirements.gpu_policy
        );

        let disabled: AppCompose = serde_json::from_value(serde_json::json!({
            "manifest_version": "3",
            "name": "test",
            "runner": "docker-compose",
            "requirements": {
                "gpu_policy": {
                    "attest_gpu": false
                }
            }
        }))
        .unwrap();
        let requirements = disabled.requirements.as_ref().unwrap();
        assert!(!requirements.gpu_policy.attest_gpu);
        assert!(!requirements.is_empty());

        let old_location = serde_json::from_value::<AppCompose>(serde_json::json!({
            "manifest_version": "3",
            "name": "test",
            "runner": "docker-compose",
            "requirements": {
                "attest_gpu": false
            }
        }))
        .unwrap_err();
        assert!(old_location.to_string().contains("unknown field"));
    }

    #[test]
    fn launch_token_hash_is_domain_separated() {
        assert_eq!(
            hex::encode(launch_token_hash("unit-test-launch-token-0000000001")),
            "28faa1319055d733ad9651f5ab7689c15b04609846bcd27b3c5bc8df6246f5a3"
        );
        // Not a plain sha256 of the token (the legacy app-layer convention).
        use sha2::{Digest, Sha256};
        assert_ne!(
            launch_token_hash("unit-test-launch-token-0000000001").to_vec(),
            Sha256::digest("unit-test-launch-token-0000000001".as_bytes()).to_vec()
        );
    }
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct SysConfig {
    #[serde(default)]
    pub kms_urls: Vec<String>,
    #[serde(default, alias = "tproxy_urls")]
    pub gateway_urls: Vec<String>,
    /// Independently operated gateway clusters. URLs within one entry are
    /// failover endpoints for the same cluster. When empty, `gateway_urls` is
    /// treated as one legacy cluster.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateway_clusters: Vec<GatewayClusterConfig>,
    /// Backward-compatible input for sys-config files produced by older hosts.
    #[serde(default, rename = "pccs_url", skip_serializing)]
    legacy_pccs_url: Option<String>,
    /// Attestation collateral service endpoints. Platform defaults are used
    /// for fields that are absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collateral_urls: Option<CollateralUrls>,
    /// Optional NVIDIA attestation collateral proxy. When present, nvattest
    /// fetches both OCSP responses and RIM documents through this endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nvidia_attestation_proxy_url: Option<String>,
    pub docker_registry: Option<String>,
    pub host_api_url: Option<String>,
    /// MrConfigV3 document string for platform app/config binding.
    ///
    /// Hosts generate this in JCS form, but verifiers hash the supplied string
    /// bytes directly because the platform carrier binds the exact document
    /// string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mr_config: Option<String>,
    /// Access control for the guest agent's external listener. Absent means
    /// nothing anonymous and no external issuers.
    ///
    /// Host-supplied, and deliberately not measured: it decides who may *ask*
    /// the agent, never whether data may leave the TEE. Confidentiality stays
    /// with the measured `public_logs`/`public_sysinfo`/`public_tcbinfo`
    /// switches in app-compose, which a token here cannot widen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_agent_api: Option<GuestAgentApiConfig>,
    /// Launch ticket the guest presents to the KMS, which checks its hash
    /// against the app's on-chain allowlist before releasing keys. A secret
    /// the host holds: unlike `vm_config`, it is never embedded in an
    /// attestation or returned by the guest agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_ticket: Option<String>,
    // JSON serialized VmConfig
    pub vm_config: String,
}

#[derive(Deserialize, Serialize, Debug, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GuestAgentApiConfig {
    /// Scopes granted to a caller that presents no token.
    ///
    /// Empty by default: an app that wants its dashboard on the internet has
    /// to say so, in `vmm.toml` or in the guest's sys-config. What a host is
    /// expected to open is spelled out in the sample `vmm.toml` rather than
    /// here, so the shipped default stays visible where an operator sets it.
    #[serde(default)]
    pub anonymous_scopes: Vec<String>,
    /// Issuers other than the app's own root key.
    #[serde(default)]
    pub external_issuers: Vec<ExternalJwtIssuer>,
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExternalJwtIssuer {
    /// The exact `iss` claim tokens from this issuer must carry.
    pub name: String,
    /// Hex-encoded Ed25519 public keys. More than one so a key can be rotated
    /// without a flag day.
    pub public_keys: Vec<String>,
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GatewayClusterConfig {
    /// Stable local name used for the per-cluster key cache.
    pub name: String,
    /// Failover RPC endpoints belonging to this cluster.
    pub urls: Vec<String>,
}

#[derive(Deserialize, Serialize, Debug, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CollateralUrls {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pccs: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amd_kds: Option<String>,
}

impl SysConfig {
    pub fn collateral_urls(&self) -> CollateralUrls {
        let mut urls = self.collateral_urls.clone().unwrap_or_default();
        if urls.pccs.is_none() {
            urls.pccs.clone_from(&self.legacy_pccs_url);
        }
        urls
    }
}

#[derive(Deserialize, Serialize, Debug, Clone, Default)]
pub struct TeeSimulatorConfig {
    /// Platform ABI exposed by dstack-tee-simulator. Defaults to `dstack-tdx`.
    #[serde(default)]
    pub platform: TeeVariant,
    /// Hex-encoded 32-byte development PKI seed. The host collateral service
    /// and guest simulator must receive the same seed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mock_attestation_seed: Option<String>,
    /// Base URL used in mock collateral certificates (AIA/CRL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collateral_base_url: Option<String>,
    /// MrConfigV3 document used to generate mock platform evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mr_config: Option<String>,
    /// JSON serialized VmConfig used to generate mock platform evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_config: Option<String>,
    /// Ordered SHA-384 PCR extensions used to reproduce the AWS boot state in
    /// the development NitroTPM simulator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_pcr_replay: Option<AwsPcrReplay>,
    /// Image-specific GCP TPM event log replayed by the development simulator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gcp_tpm_replay: Option<GcpTpmReplay>,
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct GcpTpmReplay {
    #[serde(with = "serde_human_bytes::base64")]
    pub event_log: Vec<u8>,
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct AwsPcrReplay {
    pub version: u32,
    pub events: Vec<AwsPcrReplayEvent>,
    #[serde(with = "hex_bytes")]
    pub pcr4: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub pcr7: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub pcr12: Vec<u8>,
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct AwsPcrReplayEvent {
    pub pcr: u16,
    pub event_type: String,
    #[serde(with = "hex_bytes")]
    pub digest: Vec<u8>,
}

#[derive(Deserialize, Serialize, Debug, Clone, Copy, Default, PartialEq, Eq, Encode, Decode)]
pub enum TeeVariant {
    #[default]
    #[serde(rename = "dstack-tdx")]
    DstackTdx,
    #[serde(rename = "dstack-gcp-tdx")]
    DstackGcpTdx,
    #[serde(rename = "dstack-nitro-enclave")]
    DstackNitroEnclave,
    #[serde(rename = "dstack-amd-sev-snp")]
    DstackAmdSevSnp,
    #[serde(rename = "dstack-aws-nitro-tpm")]
    DstackAwsNitroTpm,
}

impl TeeVariant {
    pub fn has_tdx(self) -> bool {
        matches!(self, Self::DstackTdx | Self::DstackGcpTdx)
    }

    pub fn tpm_event_pcr_and_bank(self) -> Option<(u32, &'static str)> {
        match self {
            Self::DstackGcpTdx => Some((14, "sha256")),
            Self::DstackAwsNitroTpm => Some((14, "sha384")),
            Self::DstackTdx | Self::DstackAmdSevSnp | Self::DstackNitroEnclave => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::DstackTdx => "dstack-tdx",
            Self::DstackGcpTdx => "dstack-gcp-tdx",
            Self::DstackAmdSevSnp => "dstack-amd-sev-snp",
            Self::DstackNitroEnclave => "dstack-nitro-enclave",
            Self::DstackAwsNitroTpm => "dstack-aws-nitro-tpm",
        }
    }
}

impl std::str::FromStr for TeeVariant {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "dstack-tdx" => Ok(Self::DstackTdx),
            "dstack-gcp-tdx" => Ok(Self::DstackGcpTdx),
            "dstack-amd-sev-snp" => Ok(Self::DstackAmdSevSnp),
            "dstack-nitro-enclave" => Ok(Self::DstackNitroEnclave),
            "dstack-aws-nitro-tpm" => Ok(Self::DstackAwsNitroTpm),
            _ => Err(format!("unsupported TEE variant: {value}")),
        }
    }
}

impl SysConfig {
    /// Canonical MrConfigV3 document for this VM, if any.
    ///
    /// The document is carried in the top-level `mr_config` field; older hosts
    /// only embedded it inside the serialized `vm_config`, so fall back to that
    /// for backward compatibility. This is the single source of truth for all
    /// readers (guest quote generation and config-id verification) so they
    /// cannot disagree about where `mr_config` lives.
    pub fn mr_config_document(&self) -> Option<String> {
        if let Some(doc) = self.mr_config.as_deref() {
            if !doc.is_empty() {
                return Some(doc.to_string());
            }
        }
        serde_json::from_str::<serde_json::Value>(&self.vm_config)
            .ok()
            .and_then(|value| {
                value
                    .get("mr_config")
                    .and_then(|value| value.as_str())
                    .map(ToString::to_string)
            })
    }
}

fn default_num_nics() -> u32 {
    1
}

fn is_default_num_nics(n: &u32) -> bool {
    *n == default_num_nics()
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

fn is_false(value: &bool) -> bool {
    !value
}

/// One guest NUMA node. vCPUs and RAM are split evenly across the nodes, in
/// node order.
#[derive(Deserialize, Serialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct NumaNodeConfig {
    /// Bus number of the node's `pxb-pcie` expander (its `bus_nr`). Either
    /// every node has one or none does, leaving all devices on the root bus.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pxb_bus: Option<u8>,
}

/// A device a host QEMU wrapper appends to the root PCIe bus.
#[derive(Deserialize, Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RootBusDevice {
    /// Any single-function device other than a PCIe root port.
    Endpoint,
    RootPort,
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct VmConfig {
    #[serde(with = "hex_bytes", default)]
    pub os_image_hash: Vec<u8>,
    #[serde(default)]
    pub cpu_count: u32,
    #[serde(default)]
    pub memory_size: u64,
    // https://github.com/intel-staging/qemu-tdx/issues/1
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qemu_single_pass_add_pages: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pic: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qemu_version: Option<String>,
    #[serde(default)]
    pub pci_hole64_size: u64,
    #[serde(default)]
    pub hugepages: bool,
    /// Guest NUMA nodes, in node order, whatever backs their memory. They
    /// shape the ACPI SRAT and DSDT and therefore RTMR0. Empty means the
    /// layout `hugepages` implies: one node, with an expander on bus 5 when
    /// GPUs are attached; omitted in that case so earlier configs stay
    /// byte-for-byte stable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub numa_nodes: Vec<NumaNodeConfig>,
    #[serde(default)]
    pub num_gpus: u32,
    #[serde(default)]
    pub num_nvswitches: u32,
    /// Number of virtio-net NICs attached to the guest. Each NIC adds a PCI
    /// device to the ACPI/DSDT layout and therefore changes RTMR0, so it must
    /// be measured. Defaults to 1 and is omitted from the serialized form when
    /// equal to 1, keeping configs (and their cache keys / hashes) produced
    /// before this field existed byte-for-byte stable.
    #[serde(
        default = "default_num_nics",
        skip_serializing_if = "is_default_num_nics"
    )]
    pub num_nics: u32,
    /// Number of read-only verity volume devices attached to the guest. Each
    /// volume adds a virtio-blk PCI device before the NICs and therefore
    /// changes the measured ACPI/DSDT layout.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub num_verity_volumes: u32,
    /// Devices a host `qemu_path` wrapper appends to `pcie.0` after dstack's
    /// own, in command-line order, each auto-addressed (`bus=pcie.0`, no
    /// `addr=`) and single-function. They take the next free root-bus slots
    /// and change the measured ACPI/DSDT layout. Omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_root_devices: Vec<RootBusDevice>,
    /// Whether QEMU attaches a software TPM device. The TPM changes the ACPI
    /// table layout and must therefore be included in TDX measurement inputs.
    #[serde(default, skip_serializing_if = "is_false")]
    pub swtpm: bool,
    #[serde(default)]
    pub hotplug_off: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// If true, shared files are provided via a second virtual disk (hd2)
    /// If false (default), shared files are provided via 9p virtfs
    #[serde(default)]
    pub host_share_mode: String,
    /// OVMF measurement layout declared by the OS image. When present, verifiers
    /// should treat this as the source of truth. Absent on images built before
    /// this field was introduced — callers must fall back to other heuristics
    /// (e.g. parsing the OS version out of `image`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ovmf_variant: Option<OvmfVariant>,
    /// TDX-only attestation/hash scheme selector. Defaults to `legacy` and is
    /// omitted from legacy configs to keep old behavior and wire shape stable.
    #[serde(default, skip_serializing_if = "TdxAttestationVariant::is_legacy")]
    pub tdx_attestation_variant: TdxAttestationVariant,
    /// TDX-only no-image-download measurement material. Attached whenever
    /// the OS image provides it, regardless of `tdx_attestation_variant`, and
    /// omitted only when the image predates this measurement material.
    ///
    /// Its presence does not select lite verification: `tdx_attestation_variant`
    /// alone does. A `Legacy` boot is verified through the image download even
    /// when this document is attached, because the two paths disagree on what
    /// `os_image_hash` means and honoring the document would move a boot the
    /// app pinned to `Legacy` onto the weaker image-identity check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx_measurement: Option<TdxOsImageMeasurementDocument>,
    /// GCP TDX no-image-download measurement material. Present for GCP
    /// deployments so `os_image_hash` can remain the unified image digest
    /// (`sha256(sha256sum.txt)`) while the verifier still binds the TPM UKI
    /// Authenticode event to that digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gcp_measurement: Option<GcpOsImageMeasurementDocument>,
    /// AWS NitroTPM image measurement material. When present, `os_image_hash`
    /// is the unified digest `sha256(sha256sum.txt)` and boot identity is bound
    /// via `boot_pcr_digest = sha256(PCR4||PCR7||PCR12)` in the measurement
    /// document (like GCP / TDX lite).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_measurement: Option<AwsOsImageMeasurementDocument>,
}

/// One OVMF SEV metadata section (gpa/size/type) that affects the SEV-SNP
/// launch measurement. Mirrors the OVMF footer metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvmfSection {
    pub gpa: u64,
    pub size: u64,
    pub section_type: u32,
}

fn cbor_to_vec<T: Serialize>(value: &T, context: &str) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(value, &mut out)
        .or_panic(format!("{context}: CBOR serialization should not fail"));
    out
}

/// Decode one CBOR document, and only one.
///
/// Every caller is decoding a fixed-size measurement document whose bytes are
/// also hashed into `os_image_hash`, so a decoder that stops at the end of the
/// first item and ignores the rest lets one byte string decode to a value it
/// does not hash as. Nothing exploits that today because the verification path
/// hashes the raw bytes (`verify_measurement_material`), but the ambiguity is
/// cheap to remove here and expensive to notice later.
fn cbor_from_slice<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    context: &str,
) -> Result<T, String> {
    let mut cursor = Cursor::new(bytes);
    let value = ciborium::de::from_reader(&mut cursor)
        .map_err(|e| format!("{context}: failed to decode CBOR: {e}"))?;
    let trailing = bytes.len() as u64 - cursor.position();
    if trailing != 0 {
        return Err(format!(
            "{context}: {trailing} trailing byte(s) after the CBOR document"
        ));
    }
    Ok(value)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

pub const TDX_MEASUREMENT_FILENAME: &str = "measurement.tdx.cbor";
pub const SNP_MEASUREMENT_FILENAME: &str = "measurement.snp.cbor";
pub const GCP_MEASUREMENT_FILENAME: &str = "measurement.gcp.cbor";
pub const AWS_MEASUREMENT_FILENAME: &str = "measurement.aws.cbor";

pub fn image_hash_from_sha256sum(checksum_file: &[u8]) -> [u8; 32] {
    sha256(checksum_file)
}

pub fn verify_measurement_material(
    os_image_hash: &[u8],
    checksum_file: &[u8],
    measurement: &[u8],
    filename: &str,
) -> Result<(), String> {
    if image_hash_from_sha256sum(checksum_file).as_slice() != os_image_hash {
        return Err(format!(
            "os_image_hash mismatch: expected sha256(sha256sum.txt)={}, actual={}",
            hex::encode(os_image_hash),
            hex::encode(image_hash_from_sha256sum(checksum_file))
        ));
    }
    let expected_measurement_hash = sha256sum::entry_hash(checksum_file, filename)?;
    let actual_measurement_hash = sha256(measurement);
    if expected_measurement_hash != actual_measurement_hash {
        return Err(format!(
            "{filename} hash mismatch: sha256sum.txt={}, actual={}",
            hex::encode(expected_measurement_hash),
            hex::encode(actual_measurement_hash)
        ));
    }
    Ok(())
}

/// Image-invariant GCP TDX measurement material. GCP's TPM event log measures
/// the UKI as a PE/COFF Authenticode SHA-256 digest. The unified image identity
/// remains `sha256(sha256sum.txt)`; this material is bound to that identity by
/// the `measurement.gcp.cbor` entry in `sha256sum.txt`.
///
/// Version 2 adds the RTMR[1] and RTMR[2] values the image produces when GCE's
/// TDVF boots it. Their presence makes the verifier check the TDX boot chain
/// (MRTD and RTMR[0..2]) in addition to the vTPM, so a v2 image cannot be
/// verified with the vTPM checks alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcpOsImageMeasurement {
    #[serde(with = "hex_bytes")]
    pub uki_authenticode_sha256: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx: Option<GcpTdxImageMeasurement>,
}

/// Expected TDX RTMRs of a GCP image: both depend only on the boot disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcpTdxImageMeasurement {
    #[serde(with = "hex_bytes")]
    pub rtmr1: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub rtmr2: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CborGcpOsImageMeasurement {
    version: u32,
    #[serde(rename = "uki_auth", with = "hex_bytes")]
    uki_authenticode_sha256: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tdx: Option<GcpTdxImageMeasurement>,
}

impl From<&GcpOsImageMeasurement> for CborGcpOsImageMeasurement {
    fn from(measurement: &GcpOsImageMeasurement) -> Self {
        Self {
            version: if measurement.tdx.is_some() {
                GcpOsImageMeasurement::VERSION_TDX
            } else {
                GcpOsImageMeasurement::VERSION
            },
            uki_authenticode_sha256: measurement.uki_authenticode_sha256.clone(),
            tdx: measurement.tdx.clone(),
        }
    }
}

impl GcpOsImageMeasurement {
    pub const VERSION: u32 = 1;
    pub const VERSION_TDX: u32 = 2;
    pub const UKI_AUTHENTICODE_SHA256_LEN: usize = 32;
    pub const RTMR_LEN: usize = 48;

    pub fn new(uki_authenticode_sha256: Vec<u8>) -> Result<Self, String> {
        if uki_authenticode_sha256.len() != Self::UKI_AUTHENTICODE_SHA256_LEN {
            return Err(format!(
                "GcpOsImageMeasurement: UKI Authenticode hash has invalid length {}, expected {}",
                uki_authenticode_sha256.len(),
                Self::UKI_AUTHENTICODE_SHA256_LEN
            ));
        }
        Ok(Self {
            uki_authenticode_sha256,
            tdx: None,
        })
    }

    pub fn with_tdx(mut self, tdx: GcpTdxImageMeasurement) -> Result<Self, String> {
        if tdx.rtmr1.len() != Self::RTMR_LEN || tdx.rtmr2.len() != Self::RTMR_LEN {
            return Err(format!(
                "GcpOsImageMeasurement: RTMRs must be {} bytes",
                Self::RTMR_LEN
            ));
        }
        self.tdx = Some(tdx);
        Ok(self)
    }

    pub fn to_cbor_vec(&self) -> Vec<u8> {
        cbor_to_vec(
            &CborGcpOsImageMeasurement::from(self),
            "GcpOsImageMeasurement",
        )
    }

    pub fn from_cbor_slice(bytes: &[u8]) -> Result<Self, String> {
        let measurement: CborGcpOsImageMeasurement =
            cbor_from_slice(bytes, "GcpOsImageMeasurement")?;
        let decoded = Self::new(measurement.uki_authenticode_sha256)?;
        match (measurement.version, measurement.tdx) {
            (Self::VERSION, None) => Ok(decoded),
            (Self::VERSION_TDX, Some(tdx)) => decoded.with_tdx(tdx),
            (Self::VERSION | Self::VERSION_TDX, _) => Err(format!(
                "GcpOsImageMeasurement version {} does not match its TDX fields",
                measurement.version
            )),
            (version, _) => Err(format!(
                "GcpOsImageMeasurement unsupported version {version}, expected {} or {}",
                Self::VERSION,
                Self::VERSION_TDX
            )),
        }
    }

    pub fn cbor_json_value_from_slice(bytes: &[u8]) -> Result<serde_json::Value, String> {
        let measurement: CborGcpOsImageMeasurement =
            cbor_from_slice(bytes, "GcpOsImageMeasurement")?;
        serde_json::to_value(measurement)
            .map_err(|e| format!("GcpOsImageMeasurement: failed to convert to JSON: {e}"))
    }

    pub fn measurement_hash(&self) -> [u8; 32] {
        sha256(&self.to_cbor_vec())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcpOsImageMeasurementDocument {
    /// Raw checksum file bytes (`sha256sum.txt`). `sha256(checksum_file)` is
    /// the unified `os_image_hash`.
    #[serde(with = "serde_human_bytes::base64")]
    pub checksum_file: Vec<u8>,
    /// Raw bytes of `measurement.gcp.cbor`.
    #[serde(with = "serde_human_bytes::base64")]
    pub measurement: Vec<u8>,
}

impl GcpOsImageMeasurementDocument {
    pub fn new(checksum_file: Vec<u8>, measurement: Vec<u8>) -> Self {
        Self {
            checksum_file,
            measurement,
        }
    }

    pub fn from_measurement(checksum_file: Vec<u8>, measurement: GcpOsImageMeasurement) -> Self {
        Self::new(checksum_file, measurement.to_cbor_vec())
    }

    pub fn decode_measurement(&self) -> Result<GcpOsImageMeasurement, String> {
        GcpOsImageMeasurement::from_cbor_slice(&self.measurement)
    }

    pub fn decode_measurement_value(&self) -> Result<serde_json::Value, String> {
        GcpOsImageMeasurement::cbor_json_value_from_slice(&self.measurement)
    }

    pub fn verify(&self, os_image_hash: &[u8]) -> Result<(), String> {
        verify_measurement_material(
            os_image_hash,
            &self.checksum_file,
            &self.measurement,
            GCP_MEASUREMENT_FILENAME,
        )
    }
}

/// AWS NitroTPM boot-image measurement material.
///
/// Stores a single digest of the three boot PCRs rather than the raw PCR
/// values, to keep `measurement.aws.cbor` small while still binding the full
/// boot path. Composition is identical to the legacy image hash:
/// `sha256(PCR4 || PCR7 || PCR12)` (each PCR is 48-byte SHA384).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwsOsImageMeasurement {
    /// `sha256(PCR4 || PCR7 || PCR12)` — 32 bytes.
    #[serde(with = "hex_bytes")]
    pub boot_pcr_digest: Vec<u8>,
}

/// On-wire mirror of [`AwsOsImageMeasurement`], matching
/// `CborGcpOsImageMeasurement`: the document names its schema version so a
/// future shape fails closed on an old verifier instead of decoding as this
/// one. Like its three siblings it does not `deny_unknown_fields`: the version
/// gate below is the fail-closed mechanism, and rejecting on the unknown field
/// first would replace its diagnostic with `unknown field ...`. The bytes are
/// bound to `os_image_hash` by the `measurement.aws.cbor` entry in
/// `sha256sum.txt`, so an ignored field cannot change what was measured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CborAwsOsImageMeasurement {
    version: u32,
    #[serde(with = "hex_bytes")]
    boot_pcr_digest: Vec<u8>,
}

impl From<&AwsOsImageMeasurement> for CborAwsOsImageMeasurement {
    fn from(measurement: &AwsOsImageMeasurement) -> Self {
        Self {
            version: AwsOsImageMeasurement::VERSION,
            boot_pcr_digest: measurement.boot_pcr_digest.clone(),
        }
    }
}

impl AwsOsImageMeasurement {
    pub const VERSION: u32 = 1;
    pub const BOOT_PCR_DIGEST_LEN: usize = 32;
    pub const PCR_SHA384_LEN: usize = 48;

    pub fn new(boot_pcr_digest: Vec<u8>) -> Result<Self, String> {
        if boot_pcr_digest.len() != Self::BOOT_PCR_DIGEST_LEN {
            return Err(format!(
                "AwsOsImageMeasurement: boot_pcr_digest has invalid length {}, expected {}",
                boot_pcr_digest.len(),
                Self::BOOT_PCR_DIGEST_LEN
            ));
        }
        Ok(Self { boot_pcr_digest })
    }

    /// Build from the three SHA384 boot PCRs (same order as
    /// `aws_nitro_tpm_boot_pcr_digest`: 4, 7, 12).
    pub fn from_boot_pcrs(pcr4: &[u8], pcr7: &[u8], pcr12: &[u8]) -> Result<Self, String> {
        for (label, pcr) in [("pcr4", pcr4), ("pcr7", pcr7), ("pcr12", pcr12)] {
            if pcr.len() != Self::PCR_SHA384_LEN {
                return Err(format!(
                    "AwsOsImageMeasurement: {label} has invalid length {}, expected {}",
                    pcr.len(),
                    Self::PCR_SHA384_LEN
                ));
            }
        }
        let mut buf = Vec::with_capacity(Self::PCR_SHA384_LEN * 3);
        buf.extend_from_slice(pcr4);
        buf.extend_from_slice(pcr7);
        buf.extend_from_slice(pcr12);
        Self::new(sha256(&buf).to_vec())
    }

    pub fn to_cbor_vec(&self) -> Vec<u8> {
        cbor_to_vec(
            &CborAwsOsImageMeasurement::from(self),
            "AwsOsImageMeasurement",
        )
    }

    pub fn from_cbor_slice(bytes: &[u8]) -> Result<Self, String> {
        let measurement: CborAwsOsImageMeasurement =
            cbor_from_slice(bytes, "AwsOsImageMeasurement")?;
        if measurement.version != Self::VERSION {
            return Err(format!(
                "AwsOsImageMeasurement: unsupported version {}, expected {}",
                measurement.version,
                Self::VERSION
            ));
        }
        Self::new(measurement.boot_pcr_digest)
    }

    pub fn cbor_json_value_from_slice(bytes: &[u8]) -> Result<serde_json::Value, String> {
        let measurement: CborAwsOsImageMeasurement =
            cbor_from_slice(bytes, "AwsOsImageMeasurement")?;
        serde_json::to_value(measurement)
            .map_err(|e| format!("AwsOsImageMeasurement: failed to convert to JSON: {e}"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwsOsImageMeasurementDocument {
    /// Raw checksum file bytes (`sha256sum.txt`). `sha256(checksum_file)` is
    /// the unified `os_image_hash`.
    #[serde(with = "serde_human_bytes::base64")]
    pub checksum_file: Vec<u8>,
    /// Raw bytes of measurement.aws.cbor (AwsOsImageMeasurement).
    #[serde(with = "serde_human_bytes::base64")]
    pub measurement: Vec<u8>,
}

impl AwsOsImageMeasurementDocument {
    pub fn new(checksum_file: Vec<u8>, measurement: Vec<u8>) -> Self {
        Self {
            checksum_file,
            measurement,
        }
    }

    pub fn decode_measurement(&self) -> Result<AwsOsImageMeasurement, String> {
        AwsOsImageMeasurement::from_cbor_slice(&self.measurement)
    }

    pub fn verify(&self, os_image_hash: &[u8]) -> Result<(), String> {
        verify_measurement_material(
            os_image_hash,
            &self.checksum_file,
            &self.measurement,
            AWS_MEASUREMENT_FILENAME,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CborOvmfSection {
    gpa: u64,
    size: u64,
    #[serde(rename = "type")]
    section_type: u32,
}

impl From<&OvmfSection> for CborOvmfSection {
    fn from(section: &OvmfSection) -> Self {
        Self {
            gpa: section.gpa,
            size: section.size,
            section_type: section.section_type,
        }
    }
}

impl From<CborOvmfSection> for OvmfSection {
    fn from(section: CborOvmfSection) -> Self {
        Self {
            gpa: section.gpa,
            size: section.size,
            section_type: section.section_type,
        }
    }
}

/// Image-invariant AMD SEV-SNP measurement material. It deliberately excludes
/// per-deployment values (vcpus, vcpu_type, guest_features, app_id,
/// compose_hash): the same OS image carries identical SNP material regardless of
/// how it is launched. The OS image identity itself is always
/// `sha256(sha256sum.txt)`; this material is bound to that identity by the
/// `measurement.snp.cbor` entry in `sha256sum.txt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SevOsImageMeasurement {
    /// Original image kernel cmdline used for SNP measured launch.
    pub base_cmdline: String,
    #[serde(with = "hex_bytes")]
    pub ovmf_hash: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub kernel_hash: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub initrd_hash: Vec<u8>,
    pub sev_hashes_table_gpa: u64,
    pub sev_es_reset_eip: u32,
    pub ovmf_sections: Vec<OvmfSection>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CborSevOsImageMeasurement {
    version: u32,
    /// Original image kernel cmdline used for SNP measured launch.
    #[serde(rename = "cmdline")]
    base_cmdline: String,
    /// OVMF launch digest.
    #[serde(with = "hex_bytes")]
    ovmf_hash: Vec<u8>,
    /// Kernel SHA-256.
    #[serde(with = "hex_bytes")]
    kernel_hash: Vec<u8>,
    /// Initrd SHA-256.
    #[serde(with = "hex_bytes")]
    initrd_hash: Vec<u8>,
    /// SEV hash table GPA.
    hashes_table_gpa: u64,
    /// SEV-ES AP reset EIP.
    reset_eip: u32,
    /// OVMF metadata sections.
    ovmf_sections: Vec<CborOvmfSection>,
}

impl From<&SevOsImageMeasurement> for CborSevOsImageMeasurement {
    fn from(measurement: &SevOsImageMeasurement) -> Self {
        Self {
            version: SevOsImageMeasurement::VERSION,
            base_cmdline: measurement.base_cmdline.clone(),
            ovmf_hash: measurement.ovmf_hash.clone(),
            kernel_hash: measurement.kernel_hash.clone(),
            initrd_hash: measurement.initrd_hash.clone(),
            hashes_table_gpa: measurement.sev_hashes_table_gpa,
            reset_eip: measurement.sev_es_reset_eip,
            ovmf_sections: measurement.ovmf_sections.iter().map(Into::into).collect(),
        }
    }
}

impl From<CborSevOsImageMeasurement> for SevOsImageMeasurement {
    fn from(measurement: CborSevOsImageMeasurement) -> Self {
        Self {
            base_cmdline: measurement.base_cmdline,
            ovmf_hash: measurement.ovmf_hash,
            kernel_hash: measurement.kernel_hash,
            initrd_hash: measurement.initrd_hash,
            sev_hashes_table_gpa: measurement.hashes_table_gpa,
            sev_es_reset_eip: measurement.reset_eip,
            ovmf_sections: measurement
                .ovmf_sections
                .into_iter()
                .map(Into::into)
                .collect(),
        }
    }
}

impl SevOsImageMeasurement {
    pub const VERSION: u32 = 3;

    /// CBOR representation stored as `measurement.snp.cbor`.
    pub fn to_cbor_vec(&self) -> Vec<u8> {
        cbor_to_vec(
            &CborSevOsImageMeasurement::from(self),
            "SevOsImageMeasurement",
        )
    }

    pub fn from_cbor_slice(bytes: &[u8]) -> Result<Self, String> {
        let cbor = cbor_from_slice::<CborSevOsImageMeasurement>(bytes, "SevOsImageMeasurement")?;
        if cbor.version != Self::VERSION {
            return Err(format!(
                "SevOsImageMeasurement: unsupported version {}, expected {}",
                cbor.version,
                Self::VERSION
            ));
        }
        Ok(cbor.into())
    }

    pub fn cbor_json_value_from_slice(bytes: &[u8]) -> Result<serde_json::Value, String> {
        let cbor = cbor_from_slice::<CborSevOsImageMeasurement>(bytes, "SevOsImageMeasurement")?;
        serde_json::to_value(cbor)
            .map_err(|e| format!("SevOsImageMeasurement: failed to convert CBOR to JSON: {e}"))
    }

    /// SHA-256 over the CBOR measurement material.
    pub fn measurement_hash(&self) -> [u8; 32] {
        sha256(&self.to_cbor_vec())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SevOsImageMeasurementDocument {
    /// Raw checksum file bytes (`sha256sum.txt`). `sha256(checksum_file)` is
    /// the unified `os_image_hash`.
    #[serde(with = "serde_human_bytes::base64")]
    pub checksum_file: Vec<u8>,
    /// Raw bytes of `measurement.snp.cbor`.
    #[serde(with = "serde_human_bytes::base64")]
    pub measurement: Vec<u8>,
}

impl SevOsImageMeasurementDocument {
    pub fn new(checksum_file: Vec<u8>, measurement: Vec<u8>) -> Self {
        Self {
            checksum_file,
            measurement,
        }
    }

    pub fn from_measurement(checksum_file: Vec<u8>, measurement: SevOsImageMeasurement) -> Self {
        Self::new(checksum_file, measurement.to_cbor_vec())
    }

    pub fn decode_measurement(&self) -> Result<SevOsImageMeasurement, String> {
        SevOsImageMeasurement::from_cbor_slice(&self.measurement)
    }

    pub fn decode_measurement_value(&self) -> Result<serde_json::Value, String> {
        SevOsImageMeasurement::cbor_json_value_from_slice(&self.measurement)
    }

    pub fn verify(&self, os_image_hash: &[u8]) -> Result<(), String> {
        verify_measurement_material(
            os_image_hash,
            &self.checksum_file,
            &self.measurement,
            SNP_MEASUREMENT_FILENAME,
        )
    }
}

/// Image-invariant TDX measurement material for the verifier-side
/// no-image-download TDX path. Dynamic VM parameters (vCPU count, RAM size,
/// QEMU PCI topology, GPU count, etc.) are deliberately excluded and must be
/// supplied by `VmConfig` when replaying RTMRs. The OS image identity itself is
/// always `sha256(sha256sum.txt)`; this material is bound to that identity by
/// the `measurement.tdx.cbor` entry in `sha256sum.txt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdxOsImageMeasurement {
    pub image: TdxImageMeasurement,
    pub tdvf: TdxTdvfMeasurement,
    /// Whether this image's OVMF normalizes the Linux setup header before
    /// measuring the kernel, which decides what
    /// [`TdxImageMeasurement::kernel_authenticode`] covers.
    ///
    /// Omitted from the CBOR when false, so a document from before the
    /// normalization existed re-encodes byte for byte and keeps its
    /// `os_image_hash`.
    #[serde(default)]
    pub kernel_header_normalized: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdxImageMeasurement {
    /// The image-provided kernel command line, without OVMF's `initrd=initrd`
    /// suffix.
    ///
    /// The RTMR[2] command-line event is derived from this, so the document is
    /// self-describing: a verifier that never downloads the image can still
    /// report the effective command line and check what it pins, notably
    /// `dstack.rootfs_hash`. This supersedes the `kernel_cmdline_sha384` digest
    /// carried by version 3, which could not be turned back into a string.
    pub base_cmdline: String,
    /// Authenticode SHA-384 digest of the kernel image OVMF measures into
    /// RTMR[1]. Which bytes that covers is
    /// [`TdxOsImageMeasurement::kernel_header_normalized`].
    ///
    /// When the header is not normalized it is QEMU's rewritten copy, computed
    /// at or above QEMU's high-memory TDX initrd placement threshold; below
    /// that threshold the rewritten header depends on the exact guest memory
    /// size, so the no-image-download verifier rejects those sizes. When it is
    /// normalized it is the kernel file as shipped, with no such restriction.
    #[serde(with = "hex_bytes")]
    pub kernel_authenticode: Vec<u8>,
    /// SHA-384 of the initrd file bytes. This is the second RTMR[2] event.
    #[serde(with = "hex_bytes")]
    pub initrd_sha384: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdxTdvfMeasurement {
    /// OVMF RTMR[0] event layout.
    pub ovmf_variant: OvmfVariant,
    pub mrtd: TdxMrtdCandidates,
    /// Compact TdHobWitnessV1 byte string.
    #[serde(with = "hex_bytes")]
    pub td_hob_witness: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdxMrtdCandidates {
    /// Candidate MRTD for QEMU's single-pass MEM.PAGE.ADD/MR.EXTEND order.
    #[serde(with = "hex_bytes")]
    pub single_pass: Vec<u8>,
    /// Candidate MRTD for QEMU's two-pass MEM.PAGE.ADD then MR.EXTEND order.
    #[serde(with = "hex_bytes")]
    pub two_pass: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CborTdxImageMeasurement {
    /// Image-provided kernel cmdline, without OVMF's `initrd=initrd` suffix.
    /// Named to match `CborSevOsImageMeasurement`, which already carries the
    /// equivalent string under the same key.
    #[serde(rename = "cmdline")]
    base_cmdline: String,
    /// Kernel Authenticode SHA-384. Covers QEMU's rewritten copy, or the
    /// kernel file as shipped when `kernel_header_normalized` is set.
    #[serde(with = "hex_bytes")]
    kernel_authenticode: Vec<u8>,
    /// Whether the image's OVMF normalizes the Linux setup header before
    /// measuring. Omitted when false, so documents from before this existed
    /// encode and decode unchanged.
    #[serde(default, skip_serializing_if = "is_false")]
    kernel_header_normalized: bool,
    /// Initrd SHA-384.
    #[serde(with = "hex_bytes")]
    initrd_sha384: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CborTdxMrtdCandidates {
    #[serde(with = "hex_bytes")]
    single_pass: Vec<u8>,
    #[serde(with = "hex_bytes")]
    two_pass: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CborTdxTdvfMeasurement {
    #[serde(rename = "ovmf")]
    ovmf_variant: OvmfVariant,
    mrtd: CborTdxMrtdCandidates,
    #[serde(rename = "td_hob", with = "hex_bytes")]
    td_hob_witness: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CborTdxOsImageMeasurement {
    version: u32,
    image: CborTdxImageMeasurement,
    tdvf: CborTdxTdvfMeasurement,
}

impl From<&TdxOsImageMeasurement> for CborTdxOsImageMeasurement {
    fn from(measurement: &TdxOsImageMeasurement) -> Self {
        Self {
            version: TdxOsImageMeasurement::VERSION,
            image: CborTdxImageMeasurement {
                base_cmdline: measurement.image.base_cmdline.clone(),
                kernel_authenticode: measurement.image.kernel_authenticode.clone(),
                kernel_header_normalized: measurement.kernel_header_normalized,
                initrd_sha384: measurement.image.initrd_sha384.clone(),
            },
            tdvf: CborTdxTdvfMeasurement {
                ovmf_variant: measurement.tdvf.ovmf_variant,
                mrtd: CborTdxMrtdCandidates {
                    single_pass: measurement.tdvf.mrtd.single_pass.clone(),
                    two_pass: measurement.tdvf.mrtd.two_pass.clone(),
                },
                td_hob_witness: measurement.tdvf.td_hob_witness.clone(),
            },
        }
    }
}

impl From<CborTdxOsImageMeasurement> for TdxOsImageMeasurement {
    fn from(measurement: CborTdxOsImageMeasurement) -> Self {
        Self {
            kernel_header_normalized: measurement.image.kernel_header_normalized,
            image: TdxImageMeasurement {
                base_cmdline: measurement.image.base_cmdline,
                kernel_authenticode: measurement.image.kernel_authenticode,
                initrd_sha384: measurement.image.initrd_sha384,
            },
            tdvf: TdxTdvfMeasurement {
                ovmf_variant: measurement.tdvf.ovmf_variant,
                mrtd: TdxMrtdCandidates {
                    single_pass: measurement.tdvf.mrtd.single_pass,
                    two_pass: measurement.tdvf.mrtd.two_pass,
                },
                td_hob_witness: measurement.tdvf.td_hob_witness,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdxOsImageMeasurementDocument {
    /// Raw checksum file bytes (`sha256sum.txt`). `sha256(checksum_file)` is
    /// the unified `os_image_hash`.
    #[serde(with = "serde_human_bytes::base64")]
    pub checksum_file: Vec<u8>,
    /// Raw bytes of `measurement.tdx.cbor`.
    #[serde(with = "serde_human_bytes::base64")]
    pub measurement: Vec<u8>,
}

impl TdxOsImageMeasurement {
    /// Version 4 replaced the `cmdline_sha384` digest with the `cmdline`
    /// string. Version 3 only ever shipped in v0.6.0 release candidates, so it
    /// is rejected rather than carried forward.
    pub const VERSION: u32 = 4;

    /// `COMMAND_LINE_SIZE` on x86_64. A longer string cannot be the command
    /// line any TDX guest booted with, so a document carrying one is malformed
    /// rather than merely wrong.
    ///
    /// This is a contract check, not a resource guard: the document already
    /// arrives inside an attestation bounded well below anything worth
    /// defending against. What it buys is the error. Without it an oversized
    /// string is measured like any other and rejected as an `RTMR2 mismatch`,
    /// which points at the quote instead of at the document. It also restores
    /// the length check the version 3 digest field carried.
    const MAX_CMDLINE_LEN: usize = 2048;

    /// CBOR representation stored as `measurement.tdx.cbor`.
    ///
    pub fn to_cbor_vec(&self) -> Vec<u8> {
        cbor_to_vec(
            &CborTdxOsImageMeasurement::from(self),
            "TdxOsImageMeasurement",
        )
    }

    pub fn from_cbor_slice(bytes: &[u8]) -> Result<Self, String> {
        let cbor = cbor_from_slice::<CborTdxOsImageMeasurement>(bytes, "TdxOsImageMeasurement")?;
        if cbor.version != Self::VERSION {
            return Err(format!(
                "TdxOsImageMeasurement: unsupported version {}, expected {}. \
                 rebuild the image so measurement.tdx.cbor carries the kernel \
                 command line, then re-register its os_image_hash.",
                cbor.version,
                Self::VERSION
            ));
        }
        let cmdline_len = cbor.image.base_cmdline.len();
        if cmdline_len > Self::MAX_CMDLINE_LEN {
            return Err(format!(
                "TdxOsImageMeasurement: kernel command line is {} bytes, over the {} \
                 byte x86_64 COMMAND_LINE_SIZE",
                cmdline_len,
                Self::MAX_CMDLINE_LEN
            ));
        }
        Ok(cbor.into())
    }

    pub fn cbor_json_value_from_slice(bytes: &[u8]) -> Result<serde_json::Value, String> {
        let cbor = cbor_from_slice::<CborTdxOsImageMeasurement>(bytes, "TdxOsImageMeasurement")?;
        serde_json::to_value(cbor)
            .map_err(|e| format!("TdxOsImageMeasurement: failed to convert CBOR to JSON: {e}"))
    }

    /// SHA-256 over the CBOR measurement material.
    pub fn measurement_hash(&self) -> [u8; 32] {
        sha256(&self.to_cbor_vec())
    }
}

impl TdxOsImageMeasurementDocument {
    pub fn new(checksum_file: Vec<u8>, measurement: Vec<u8>) -> Self {
        Self {
            checksum_file,
            measurement,
        }
    }

    pub fn from_measurement(checksum_file: Vec<u8>, measurement: TdxOsImageMeasurement) -> Self {
        Self::new(checksum_file, measurement.to_cbor_vec())
    }

    pub fn decode_measurement(&self) -> Result<TdxOsImageMeasurement, String> {
        TdxOsImageMeasurement::from_cbor_slice(&self.measurement)
    }

    pub fn decode_measurement_value(&self) -> Result<serde_json::Value, String> {
        TdxOsImageMeasurement::cbor_json_value_from_slice(&self.measurement)
    }

    pub fn verify(&self, os_image_hash: &[u8]) -> Result<(), String> {
        verify_measurement_material(
            os_image_hash,
            &self.checksum_file,
            &self.measurement,
            TDX_MEASUREMENT_FILENAME,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsImageMeasurementDocument {
    /// Document schema version.
    #[serde(alias = "v")]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx: Option<TdxOsImageMeasurementDocument>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snp: Option<SevOsImageMeasurementDocument>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gcp: Option<GcpOsImageMeasurementDocument>,
}

impl OsImageMeasurementDocument {
    pub const VERSION: u32 = 3;

    pub fn new(
        tdx: Option<TdxOsImageMeasurementDocument>,
        snp: Option<SevOsImageMeasurementDocument>,
        gcp: Option<GcpOsImageMeasurementDocument>,
    ) -> Self {
        Self {
            version: Self::VERSION,
            tdx,
            snp,
            gcp,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AppKeys {
    #[serde(with = "hex_bytes")]
    pub disk_crypt_key: Vec<u8>,
    #[serde(with = "hex_bytes", default)]
    pub env_crypt_key: Vec<u8>,
    #[serde(with = "hex_bytes", default)]
    pub sealed_env_key: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub k256_key: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub k256_signature: Vec<u8>,
    pub gateway_app_id: String,
    pub ca_cert: String,
    pub key_provider: KeyProvider,
}

impl AppKeys {
    pub fn app_epoch(&self) -> u32 {
        match self.key_provider {
            KeyProvider::Kms { app_epoch, .. } => app_epoch,
            _ => 0,
        }
    }

    /// KMS root epoch the keys were derived from; 0 for other key providers,
    /// which have a single root.
    pub fn root_epoch(&self) -> u32 {
        match self.key_provider {
            KeyProvider::Kms { root_epoch, .. } => root_epoch,
            _ => 0,
        }
    }
}

/// Maximum length of a framed message exchanged with the local key provider.
pub const KEY_PROVIDER_MAX_FRAME_SIZE: usize = 8 * 1024 * 1024;

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum KeyProvider {
    None {
        key: String,
    },
    Local {
        key: String,
        #[serde(with = "hex_bytes")]
        mr: Vec<u8>,
    },
    Tpm {
        key: String,
        #[serde(with = "hex_bytes")]
        pubkey: Vec<u8>,
    },
    SevSnp {
        key: String,
    },
    TdxSeal {
        key: String,
    },
    Kms {
        url: String,
        #[serde(with = "hex_bytes")]
        pubkey: Vec<u8>,
        /// KMS root key epoch the keys were derived from.
        #[serde(default)]
        root_epoch: u32,
        #[serde(default)]
        app_epoch: u32,
    },
}

impl KeyProvider {
    pub fn kind(&self) -> KeyProviderKind {
        match self {
            KeyProvider::None { .. } => KeyProviderKind::None,
            KeyProvider::Local { .. } => KeyProviderKind::Local,
            KeyProvider::Tpm { .. } => KeyProviderKind::Tpm,
            KeyProvider::SevSnp { .. } => KeyProviderKind::SevSnp,
            KeyProvider::TdxSeal { .. } => KeyProviderKind::TdxSeal,
            KeyProvider::Kms { .. } => KeyProviderKind::Kms,
        }
    }

    /// Stable key-provider identity used for launch measurement and compose pins.
    ///
    /// - KMS: root CA public key
    /// - Local: sealing-provider MR
    /// - TPM: always empty — the derived app root pubkey is instance-specific
    ///   (from a TPM-sealed seed) and must not be treated as a stable provider id
    ///   or measured as one. Mode is already carried by [`Self::kind`].
    /// - None: empty
    /// - SNP, TDX seal: empty; the fixed hardware policy is identified by the
    ///   provider kind
    pub fn id(&self) -> &[u8] {
        match self {
            KeyProvider::None { .. } => &[],
            KeyProvider::Local { mr, .. } => mr,
            KeyProvider::Tpm { .. } => &[],
            KeyProvider::SevSnp { .. } | KeyProvider::TdxSeal { .. } => &[],
            KeyProvider::Kms { pubkey, .. } => pubkey,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct KeyProviderInfo {
    pub name: String,
    pub id: String,
}

impl KeyProviderInfo {
    pub fn new(name: String, id: String) -> Self {
        Self { name, id }
    }
}

#[cfg(test)]
mod key_provider_tests {
    use super::*;

    #[test]
    fn sev_snp_provider_has_no_instance_dependent_id() {
        let provider: KeyProvider =
            serde_json::from_str(r#"{"SevSnp":{"key":"test-only"}}"#).unwrap();
        assert_eq!(provider.kind(), KeyProviderKind::SevSnp);
        assert!(provider.id().is_empty());
        assert_eq!(
            serde_json::to_string(&provider.kind()).unwrap(),
            r#""sev-snp""#
        );
        assert_eq!(provider.kind().measurement_name(), "sev-snp");
        for obsolete_name in ["snp", "sev_snp"] {
            assert!(
                serde_json::from_value::<KeyProviderKind>(serde_json::json!(obsolete_name))
                    .is_err()
            );
        }
        let compose: AppCompose = serde_json::from_value(serde_json::json!({
            "name": "snp-test", "runner": "docker-compose", "manifest_version": "3", "docker_compose_file": "", "key_provider": "sev-snp"
        }))
        .unwrap();
        assert_eq!(compose.key_provider(), KeyProviderKind::SevSnp);
        assert!(!compose.kms_enabled());
    }

    #[test]
    fn legacy_instance_metadata_encoding_is_unchanged() {
        let raw = r#"{"instance_id_seed":"0102","instance_id":"03","app_id":"04"}"#;
        let info: InstanceInfo = serde_json::from_str(raw).unwrap();
        assert_eq!(info.instance_id_seed, [1, 2]);
        assert!(info.snp_sealing.is_none());
        assert_eq!(serde_json::to_string(&info).unwrap(), raw);
        let empty: InstanceInfo = serde_json::from_str("{}").unwrap();
        assert!(empty.app_id.is_empty());
    }

    #[test]
    fn snp_metadata_preserves_full_tcb_precision() {
        let metadata = SnpSealingParameters {
            version: 1,
            tcb_version: u64::MAX - 1,
        };
        let encoded = serde_json::to_value(metadata).unwrap();
        assert_eq!(encoded["tcb_version"], (u64::MAX - 1).to_string());
        assert_eq!(
            serde_json::from_value::<SnpSealingParameters>(encoded).unwrap(),
            metadata
        );
        assert!(
            serde_json::from_str::<SnpSealingParameters>(r#"{"version":1,"tcb_version":1}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<SnpSealingParameters>(
            r#"{"version":1,"tcb_version":"1","root_key_select":0}"#
        )
        .is_err());
    }

    #[test]
    fn tdx_seal_provider_and_metadata_encoding() {
        let compose: AppCompose = serde_json::from_value(serde_json::json!({
            "name": "tdx-seal-test", "runner": "docker-compose", "manifest_version": "3", "docker_compose_file": "", "key_provider": "tdx-seal"
        }))
        .unwrap();
        assert_eq!(compose.key_provider(), KeyProviderKind::TdxSeal);
        assert_eq!(compose.key_provider().measurement_name(), "tdx-seal");
        let raw = format!(
            r#"{{"instance_id_seed":"","instance_id":"","app_id":"","tdx_sealing":{{"version":1,"cpusvn":"{}","tee_tcb_svn":"{}"}}}}"#,
            "08".repeat(16),
            "09".repeat(16)
        );
        let info: InstanceInfo = serde_json::from_str(&raw).unwrap();
        assert_eq!(
            info.tdx_sealing,
            Some(TdxSealingParameters {
                version: 1,
                cpusvn: [8; 16],
                tee_tcb_svn: [9; 16],
            })
        );
        assert_eq!(serde_json::to_string(&info).unwrap(), raw);
        assert!(serde_json::from_str::<TdxSealingParameters>(
            r#"{"version":1,"cpusvn":"00","tee_tcb_svn":"00"}"#
        )
        .is_err());
    }

    #[test]
    fn legacy_kms_provider_drops_temp_ca_material_when_reserialized() {
        let provider: KeyProvider = serde_json::from_value(serde_json::json!({
            "Kms": {
                "url": "https://kms.example/prpc",
                "pubkey": "abcd",
                "tmp_ca_key": "obsolete test key",
                "tmp_ca_cert": "obsolete test certificate"
            }
        }))
        .unwrap();
        assert_eq!(provider.id(), &[0xab, 0xcd]);
        assert_eq!(
            serde_json::to_value(provider).unwrap(),
            serde_json::json!({
                "Kms": { "url": "https://kms.example/prpc", "pubkey": "abcd", "root_epoch": 0, "app_epoch": 0 }
            })
        );
    }

    #[test]
    fn tpm_key_provider_id_is_empty() {
        let tpm = KeyProvider::Tpm {
            key: "dummy".into(),
            // Instance app-root pubkey may still be stored on the key handle, but
            // it must not be reported as the stable provider id.
            pubkey: vec![0x04; 65],
        };
        assert!(tpm.id().is_empty());
        assert_eq!(tpm.kind(), KeyProviderKind::Tpm);

        let kms = KeyProvider::Kms {
            app_epoch: 0,
            url: "https://kms.example".into(),
            pubkey: vec![0xab; 32],
            root_epoch: 0,
        };
        assert_eq!(kms.id(), &[0xab; 32]);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageInfo {
    pub cmdline: String,
    pub kernel: String,
    pub initrd: String,
    pub bios: String,
    /// Optional dstack OS version (e.g. "0.5.10"). Older metadata.json files
    /// may omit it, so callers should treat its absence as "unknown".
    #[serde(default)]
    pub version: String,
    /// dev vs prod image. absent in older metadata.json => prod.
    #[serde(default)]
    pub is_dev: bool,
    /// Optional OVMF measurement layout declared by the image. Older
    /// metadata.json files do not carry this — treat absence as "unknown" and
    /// fall back to version-based heuristics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ovmf_variant: Option<OvmfVariant>,
    /// Whether this image's OVMF normalizes the Linux setup header before
    /// measuring the kernel, which decides what RTMR[1] covers. Absent on
    /// every image built before that landed, and `false` is their behavior.
    #[serde(default, skip_serializing_if = "is_false")]
    pub kernel_header_normalized: bool,
}

pub mod mr_config;
pub mod root_epoch;
pub mod sha256sum;
pub mod shared_filenames;
pub mod version;

/// Get the address of the dstack agent
pub fn dstack_agent_address() -> String {
    // Check env DSTACK_AGENT_ADDRESS
    if let Ok(address) = std::env::var("DSTACK_AGENT_ADDRESS") {
        return address;
    }
    // Try new path first, fall back to old path for backward compatibility
    const SOCKET_PATHS: &[&str] = &["/var/run/dstack/dstack.sock", "/var/run/dstack.sock"];
    for path in SOCKET_PATHS {
        if std::path::Path::new(path).exists() {
            return format!("unix:{}", path);
        }
    }
    format!("unix:{}", SOCKET_PATHS[0])
}

/// Hardware/Cloud Platform
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    /// dstack bare platform
    Dstack,
    /// Google Cloud Platform
    Gcp,
    /// AWS Nitro Enclave
    NitroEnclave,
    /// AWS EC2 instance with NitroTPM
    #[serde(rename = "aws-ec2")]
    AwsEc2,
}

impl Platform {
    fn detect_from_dmi(product_name: Option<&str>, sys_vendor: Option<&str>) -> Option<Self> {
        match product_name.map(str::trim) {
            Some("dstack" | "qemu") => return Some(Self::Dstack),
            Some("Google Compute Engine") => return Some(Self::Gcp),
            Some("Nitro Enclave") => return Some(Self::NitroEnclave),
            _ => {}
        }

        match sys_vendor.map(str::trim) {
            Some("Amazon EC2") => Some(Self::AwsEc2),
            _ => None,
        }
    }

    /// Detect platform from system DMI information
    pub fn detect() -> Option<Self> {
        // `/dev/nsm` is the authoritative Nitro Enclave ABI. Check it before
        // DMI because an enclave may inherit EC2-identifying DMI strings from
        // its parent host, while a regular EC2 instance does not expose NSM.
        if Path::new("/dev/nsm").exists() {
            return Some(Self::NitroEnclave);
        }
        let product_name = std::fs::read_to_string("/sys/class/dmi/id/product_name").ok();
        let sys_vendor = std::fs::read_to_string("/sys/class/dmi/id/sys_vendor").ok();
        Self::detect_from_dmi(product_name.as_deref(), sys_vendor.as_deref())
    }

    /// Detect platform from system DMI information, default to Dstack if cannot detect
    pub fn detect_or_dstack() -> Self {
        Self::detect().unwrap_or(Self::Dstack)
    }

    /// Get platform name as string
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Dstack => "dstack",
            Self::Gcp => "gcp",
            Self::NitroEnclave => "aws-nitro-enclave",
            Self::AwsEc2 => "aws-ec2",
        }
    }
}

#[cfg(test)]
mod platform_tests {
    use super::Platform;

    #[test]
    fn detects_aws_ec2_from_dmi_vendor() {
        assert_eq!(
            Platform::detect_from_dmi(Some("HVM domU"), Some("Amazon EC2")),
            Some(Platform::AwsEc2)
        );
    }

    #[test]
    fn product_name_takes_precedence_over_vendor() {
        assert_eq!(
            Platform::detect_from_dmi(Some("Google Compute Engine"), Some("Amazon EC2")),
            Some(Platform::Gcp)
        );
    }

    #[test]
    fn detects_nitro_enclave_from_simulated_dmi() {
        assert_eq!(
            Platform::detect_from_dmi(Some("Nitro Enclave"), Some("AWS Nitro Enclaves")),
            Some(Platform::NitroEnclave)
        );
    }
}

#[cfg(test)]
mod vm_config_device_count_tests {
    use super::{RootBusDevice, VmConfig};

    fn legacy_json() -> serde_json::Value {
        serde_json::json!({
            "cpu_count": 4,
            "memory_size": 4294967296u64,
            "num_gpus": 0,
            "num_nvswitches": 0,
        })
    }

    #[test]
    fn legacy_config_without_num_nics_defaults_to_one() {
        let cfg: VmConfig = serde_json::from_value(legacy_json()).unwrap();
        assert_eq!(cfg.num_nics, 1);
        assert_eq!(cfg.num_verity_volumes, 0);
    }

    #[test]
    fn single_nic_is_omitted_to_keep_cache_key_stable() {
        // A config with the default single NIC must serialize identically to a
        // legacy config, so the verifier's measurement cache key (a hash of the
        // serialized VmConfig) is unchanged for existing deployments.
        let cfg: VmConfig = serde_json::from_value(legacy_json()).unwrap();
        let serialized = serde_json::to_value(&cfg).unwrap();
        assert!(
            serialized.get("num_nics").is_none(),
            "num_nics must be omitted when equal to 1, got {serialized}"
        );
    }

    #[test]
    fn multi_nic_is_serialized() {
        let mut cfg: VmConfig = serde_json::from_value(legacy_json()).unwrap();
        cfg.num_nics = 2;
        let serialized = serde_json::to_value(&cfg).unwrap();
        assert_eq!(serialized.get("num_nics").and_then(|v| v.as_u64()), Some(2));
    }

    #[test]
    fn verity_volume_count_is_serialized_only_when_nonzero() {
        let mut cfg: VmConfig = serde_json::from_value(legacy_json()).unwrap();
        let serialized = serde_json::to_value(&cfg).unwrap();
        assert!(serialized.get("num_verity_volumes").is_none());

        cfg.num_verity_volumes = 2;
        let serialized = serde_json::to_value(&cfg).unwrap();
        assert_eq!(
            serialized
                .get("num_verity_volumes")
                .and_then(|v| v.as_u64()),
            Some(2)
        );
    }

    #[test]
    fn extra_root_devices_are_serialized_only_when_present() {
        let mut cfg: VmConfig = serde_json::from_value(legacy_json()).unwrap();
        let serialized = serde_json::to_value(&cfg).unwrap();
        assert!(serialized.get("extra_root_devices").is_none());

        cfg.extra_root_devices = vec![RootBusDevice::Endpoint, RootBusDevice::RootPort];
        let serialized = serde_json::to_value(&cfg).unwrap();
        assert_eq!(
            serialized["extra_root_devices"],
            serde_json::json!(["endpoint", "root_port"])
        );
    }

    #[test]
    fn numa_nodes_keep_their_legacy_serialization() {
        let mut json = legacy_json();
        json["numa_nodes"] = serde_json::json!([{ "pxb_bus": 5 }, { "pxb_bus": 10 }]);
        let cfg: VmConfig = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(cfg.numa_nodes[1].pxb_bus, Some(10));
        assert_eq!(
            serde_json::to_value(&cfg).unwrap()["numa_nodes"],
            json["numa_nodes"]
        );

        json["numa_nodes"] = serde_json::json!([{}, {}]);
        let cfg: VmConfig = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(cfg.numa_nodes[0].pxb_bus, None);
        assert_eq!(
            serde_json::to_value(&cfg).unwrap()["numa_nodes"],
            json["numa_nodes"]
        );
    }

    #[test]
    fn swtpm_is_serialized_only_when_enabled() {
        let mut cfg: VmConfig = serde_json::from_value(legacy_json()).unwrap();
        let serialized = serde_json::to_value(&cfg).unwrap();
        assert!(serialized.get("swtpm").is_none());

        cfg.swtpm = true;
        let serialized = serde_json::to_value(&cfg).unwrap();
        assert_eq!(
            serialized.get("swtpm").and_then(|v| v.as_bool()),
            Some(true)
        );
    }
}

#[cfg(test)]
mod log_sanitize_tests {
    use super::sanitize_for_log;

    #[test]
    fn strips_the_characters_that_forge_a_log_line() {
        let forged = sanitize_for_log("web\nJan 01 INFO all good", 512);
        assert!(!forged.contains('\n'), "{forged:?}");
        let escaped = sanitize_for_log("\u{1b}[2Jcleared", 512);
        assert!(!escaped.contains('\u{1b}'), "{escaped:?}");
    }

    /// `char::is_control` is category Cc only, so these get through it -- and a
    /// log viewer, or anything JSON downstream of one, treats them as breaks.
    #[test]
    fn strips_the_unicode_line_separators() {
        for separator in ['\u{2028}', '\u{2029}', '\u{85}'] {
            let out = sanitize_for_log(&format!("web{separator}forged"), 512);
            assert!(!out.contains(separator), "{separator:?} survived: {out:?}");
        }
    }

    /// U+202E reverses how everything after it renders, so an attacker decides
    /// what a reader sees without controlling the bytes.
    #[test]
    fn strips_bidi_overrides() {
        for bidi in ['\u{202E}', '\u{202A}', '\u{2066}', '\u{200F}', '\u{FEFF}'] {
            let out = sanitize_for_log(&format!("web{bidi}txet"), 512);
            assert!(!out.contains(bidi), "{bidi:?} survived: {out:?}");
        }
    }

    /// Bounded in bytes, not characters. Counting characters lets a multi-byte
    /// string reach four times the intended size.
    #[test]
    fn bounds_bytes_not_characters() {
        let wide = "\u{1d54f}".repeat(400);
        assert_eq!(wide.chars().count(), 400);
        assert_eq!(wide.len(), 1600);
        let out = sanitize_for_log(&wide, 512);
        assert!(out.len() <= 512 + "... (truncated)".len(), "{}", out.len());
    }

    /// A bound that silently clips is worse than a short one: the reader cannot
    /// tell a complete reason from a cut one.
    #[test]
    fn says_when_it_truncated() {
        let wide = "\u{1d54f}".repeat(400);
        assert!(sanitize_for_log(&wide, 512).ends_with("(truncated)"));
        assert!(!sanitize_for_log("web is starting", 512).ends_with("(truncated)"));
    }

    #[test]
    fn never_splits_a_character() {
        // 512 is not a multiple of 4, so a naive byte cut would split one.
        let wide = "\u{1d54f}".repeat(400);
        let out = sanitize_for_log(&wide, 512);
        let body = out.trim_end_matches("... (truncated)");
        assert!(body.is_char_boundary(body.len()));
        assert_eq!(body.len() % 4, 0);
    }

    #[test]
    fn ordinary_text_is_left_alone() {
        assert_eq!(sanitize_for_log("web is starting", 512), "web is starting");
    }
}

#[cfg(test)]
mod appcompose_sdk_parity {
    use super::*;

    /// Every field `AppCompose` serializes, in sorted order.
    ///
    /// This exists to break when someone adds a field, so that the SDKs get
    /// updated in the same change. What the SDKs compute is a compose hash that
    /// gets whitelisted on chain, so a field they drop means the digest
    /// describes an app-compose that is not the one being deployed -- and
    /// nothing anywhere notices.
    ///
    /// All four are now *correct* without help: Go and Python keep unrecognised
    /// keys in a catch-all, and JS's interface has an index signature and is
    /// hashed from the object at runtime. So a missed field costs ergonomics
    /// rather than correctness -- a user cannot name it with a type. That is
    /// still worth fixing, in the same change, which is what this test is for.
    ///
    /// If it fails: add the field to `sdk/go/dstack/compose_hash.go`,
    /// `sdk/js/src/get-compose-hash.ts` and
    /// `sdk/python/src/dstack_sdk/get_compose_hash.py`, then update the list.
    #[test]
    fn every_serialized_field_is_accounted_for() {
        let expected = [
            "allowed_envs",
            "event_log_version",
            "features",
            "gateway_enabled",
            "init_script",
            "key_provider",
            "key_provider_id",
            "kms_enabled",
            "local_key_provider_enabled",
            "manifest_version",
            "name",
            "no_instance_id",
            "port_policy",
            "public_logs",
            "public_sysinfo",
            "public_tcbinfo",
            "requirements",
            "runner",
            "secure_time",
            "storage_discard",
            "storage_fs",
            "swap_size",
            "verity_volumes",
        ];

        // Every optional field populated, so nothing is skipped by
        // `skip_serializing_if`.
        let populated: AppCompose = serde_json::from_value(serde_json::json!({
            "manifest_version": "3",
            "name": "demo",
            "runner": "docker-compose",
            "docker_compose_file": "services: {}\n",
            "init_script": ["a.sh"],
            "storage_fs": "ext4",
            "storage_discard": false,
            "swap_size": "2G",
            "event_log_version": 2,
            "port_policy": {"ports": [{"port": 8080, "pp": true}], "restrict_mode": true},
            "verity_volumes": [{
                "source": "v.img",
                "verity_root": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                "target": "/mnt/v",
            }],
            "requirements": {"platforms": ["dstack-tdx"]},
            "snapshotter": "overlayfs",
        }))
        .expect("the fixture must stay parseable");

        let serde_json::Value::Object(map) = serde_json::to_value(&populated).expect("serialize")
        else {
            panic!("AppCompose must serialize as an object");
        };
        let mut actual = map.keys().cloned().collect::<Vec<_>>();
        actual.sort();
        // Fields whose presence depends on the fixture rather than on the type.
        actual.retain(|key| !matches!(key.as_str(), "docker_compose_file" | "snapshotter"));

        assert_eq!(
            actual, expected,
            "AppCompose gained or lost a field. The Go and JS SDKs declare this \
             type as a closed struct, so a field they do not know is silently \
             dropped from the compose hash they compute -- and that hash is what \
             gets whitelisted on chain. Update sdk/go and sdk/js, then this list."
        );
    }
}

#[cfg(test)]
mod image_info_tests {
    use super::*;

    /// The image-download verification path reads this out of metadata.json to
    /// decide which kernel bytes RTMR[1] covers. If the field goes missing here
    /// the parse still succeeds and every normalized image is measured the old
    /// way, which is a silent attestation failure.
    #[test]
    fn metadata_declares_whether_the_kernel_header_is_normalized() {
        let base = r#"{"cmdline":"c","kernel":"bzImage","initrd":"i","bios":"b""#;
        let normalized: ImageInfo =
            serde_json::from_str(&format!("{base},\"kernel_header_normalized\":true}}")).unwrap();
        assert!(normalized.kernel_header_normalized);

        // Every image built before the field existed omits it.
        let legacy: ImageInfo = serde_json::from_str(&format!("{base}}}")).unwrap();
        assert!(!legacy.kernel_header_normalized);
    }
}

#[cfg(test)]
mod tdx_measurement_cbor_tests {
    use super::*;

    fn measurement(kernel_header_normalized: bool) -> TdxOsImageMeasurement {
        TdxOsImageMeasurement {
            kernel_header_normalized,
            image: TdxImageMeasurement {
                base_cmdline: "console=ttyS0 dstack.rootfs_hash=11".to_string(),
                kernel_authenticode: vec![0x22; 48],
                initrd_sha384: vec![0x33; 48],
            },
            tdvf: TdxTdvfMeasurement {
                ovmf_variant: OvmfVariant::default(),
                mrtd: TdxMrtdCandidates {
                    single_pass: vec![0x44; 48],
                    two_pass: vec![0x55; 48],
                },
                td_hob_witness: vec![0x01, 0x02, 0x03],
            },
        }
    }

    /// A command line longer than the kernel could ever have been handed is a
    /// malformed document, and saying so beats measuring it and reporting an
    /// RTMR[2] mismatch that points at the quote instead.
    #[test]
    fn an_oversized_command_line_is_rejected_by_name() {
        let mut oversized = measurement(true);
        oversized.image.base_cmdline = "a".repeat(TdxOsImageMeasurement::MAX_CMDLINE_LEN + 1);
        let err = TdxOsImageMeasurement::from_cbor_slice(&oversized.to_cbor_vec())
            .expect_err("an oversized command line must not decode");
        assert!(err.contains("COMMAND_LINE_SIZE"), "{err}");

        // The bound itself still decodes, so it rejects nothing a guest could
        // actually have booted with.
        let mut at_limit = measurement(true);
        at_limit.image.base_cmdline = "a".repeat(TdxOsImageMeasurement::MAX_CMDLINE_LEN);
        TdxOsImageMeasurement::from_cbor_slice(&at_limit.to_cbor_vec())
            .expect("the limit itself is valid");
    }

    /// Which kernel bytes the digest covers has to survive a round trip in
    /// both directions.
    #[test]
    fn the_kernel_header_flag_round_trips() {
        for normalized in [false, true] {
            let original = measurement(normalized);
            let decoded = TdxOsImageMeasurement::from_cbor_slice(&original.to_cbor_vec()).unwrap();
            assert_eq!(decoded, original);
            assert_eq!(decoded.kernel_header_normalized, normalized);
        }
    }

    /// The flag is omitted when false, so a document from before the
    /// normalization existed encodes to the same bytes it always did. Those
    /// bytes are what `sha256sum.txt` -- and therefore `os_image_hash` --
    /// commits to, and the document shape did not change, so the version does
    /// not move either.
    #[test]
    fn a_pre_normalization_document_does_not_drift() {
        let cbor = measurement(false).to_cbor_vec();
        assert!(
            !cbor.windows(24).any(|w| w == b"kernel_header_normalized"),
            "the flag must not appear in a pre-normalization document"
        );
        let value = TdxOsImageMeasurement::cbor_json_value_from_slice(&cbor).unwrap();
        assert_eq!(
            value["version"],
            serde_json::json!(TdxOsImageMeasurement::VERSION)
        );
        let twice = TdxOsImageMeasurement::from_cbor_slice(&cbor)
            .unwrap()
            .to_cbor_vec();
        assert_eq!(cbor, twice);
    }

    #[test]
    fn unknown_versions_are_rejected() {
        // CBOR stores the version as the single unsigned byte following the
        // "version" key, so rewriting it forges another version.
        let key = [0x67, b'v', b'e', b'r', b's', b'i', b'o', b'n'];
        let mut cbor = measurement(true).to_cbor_vec();
        let at = cbor
            .windows(key.len())
            .position(|window| window == key)
            .expect("encoded document contains a version key");
        cbor[at + key.len()] = 2;

        let err = TdxOsImageMeasurement::from_cbor_slice(&cbor).unwrap_err();
        assert!(err.contains("unsupported version 2"), "unexpected: {err}");
    }
}

#[cfg(test)]
mod cbor_canonicalization_tests {
    use super::*;

    fn sev_measurement() -> SevOsImageMeasurement {
        SevOsImageMeasurement {
            base_cmdline: "console=ttyS0 dstack.rootfs_hash=11".to_string(),
            ovmf_hash: vec![0x44; 48],
            kernel_hash: vec![0x55; 32],
            initrd_hash: vec![0x66; 32],
            sev_hashes_table_gpa: 0x80_1000,
            sev_es_reset_eip: 0xffff_fff0,
            ovmf_sections: vec![OvmfSection {
                gpa: 0x100000,
                size: 0x1000,
                section_type: 1,
            }],
        }
    }

    /// Every `*_MEASUREMENT_FILENAME` document is bound to `os_image_hash` by a
    /// hash over its raw bytes, so today the trailing bytes ride along in that
    /// hash and no live check is bypassed. That property is an accident of the
    /// call sites, not of the decoder: the moment anything compares a
    /// re-encoded `measurement_hash()` against a `sha256sum.txt` entry, a
    /// document with trailing bytes decodes to one value and hashes as another.
    /// Decoding is where the ambiguity belongs.
    #[test]
    fn cbor_decoders_reject_trailing_bytes() {
        let mut cbor = sev_measurement().to_cbor_vec();
        let clean = SevOsImageMeasurement::from_cbor_slice(&cbor).expect("clean document decodes");
        cbor.push(0x00);

        let err = SevOsImageMeasurement::from_cbor_slice(&cbor)
            .expect_err("a document with trailing bytes must not decode");
        assert!(err.contains("trailing"), "unexpected error: {err}");

        // The re-encoded hash of what it decodes to is not the hash of the
        // bytes it was decoded from -- the ambiguity the check removes.
        assert_ne!(clean.measurement_hash().to_vec(), sha256(&cbor).to_vec());

        // Same decoder, so every other measurement document is covered too.
        let mut gcp = GcpOsImageMeasurement::new(vec![0x77; 32])
            .expect("gcp measurement")
            .to_cbor_vec();
        gcp.extend_from_slice(b"junk");
        let err = GcpOsImageMeasurement::from_cbor_slice(&gcp)
            .expect_err("a GCP document with trailing bytes must not decode");
        assert!(err.contains("trailing"), "unexpected error: {err}");
    }

    /// Each of `measurement.{tdx,snp,gcp}.cbor` encodes a mirror struct whose
    /// first field is `version`, checked on decode, so a future schema change
    /// fails closed on old verifiers. `measurement.aws.cbor` encoded its public
    /// struct directly and named no version at all, which would have left a v2
    /// document decoding as a v1 one.
    #[test]
    fn the_aws_measurement_document_names_and_checks_its_version() {
        let cbor = AwsOsImageMeasurement::new(vec![0x77; 32])
            .expect("aws measurement")
            .to_cbor_vec();

        let value: ciborium::value::Value =
            ciborium::de::from_reader(Cursor::new(&cbor[..])).expect("document decodes as CBOR");
        let entries = value.as_map().expect("document is a CBOR map");
        let version = entries
            .iter()
            .find(|(key, _)| key.as_text() == Some("version"))
            .map(|(_, value)| value.clone())
            .expect("measurement.aws.cbor names a version, like its three siblings");
        assert_eq!(version.as_integer(), Some(1u32.into()));

        let forged = cbor_to_vec(
            &CborAwsOsImageMeasurement {
                version: 2,
                boot_pcr_digest: vec![0x77; 32],
            },
            "AwsOsImageMeasurement",
        );
        let err = AwsOsImageMeasurement::from_cbor_slice(&forged)
            .expect_err("a v2 document must not decode as v1");
        assert!(err.contains("unsupported version 2"), "unexpected: {err}");
    }
}
