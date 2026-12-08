// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! render the config files `dstackup install` writes:
//!
//! * `kms.toml` — embedded into the KMS-in-CVM app-compose; this is the
//!   single-node config (webhook auth + `enforce_self_authorization =
//!   false` + a set `auto_bootstrap_domain`, the combination validated to make
//!   bootstrap hands-off).
//! * `auth-allowlist.json` — read by the host-side Rust auth webhook.
//! * `vmm.toml` — the host VMM config (gateway off; management-API auth token
//!   set by `dstackup install`).

use crate::host::Platform;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::Path;

pub const MIN_KMS_VERSION: (u64, u64, u64) = (0, 6, 6);
pub const MIN_KMS_VERSION_STR: &str = "0.6.6";

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AllowlistFile {
    #[serde(default)]
    os_images: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kms_contract_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_epochs: Option<Vec<AllowlistRootEpoch>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    current_root_epoch: Option<usize>,
    #[serde(default)]
    apps: BTreeMap<String, AllowlistAppEntry>,
    #[serde(flatten)]
    extra: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AllowlistRootEpoch {
    #[serde(default)]
    ca_pubkey: String,
    #[serde(default)]
    k256_pubkey: String,
    #[serde(flatten)]
    extra: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AllowlistAppEntry {
    #[serde(default)]
    compose_hashes: Vec<String>,
    #[serde(default)]
    devices: Vec<String>,
    #[serde(default)]
    allow_any_device: bool,
    #[serde(flatten)]
    extra: serde_json::Map<String, serde_json::Value>,
}

impl AllowlistFile {
    fn load_optional(path: &Path) -> Result<Option<Self>> {
        let body = match std::fs::read_to_string(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(e).with_context(|| format!("reading allowlist {}", path.display()))
            }
        };
        let parsed = serde_json::from_str(&body)
            .with_context(|| format!("parsing allowlist {}", path.display()))?;
        Ok(Some(parsed))
    }

    fn save(&self, path: &Path) -> Result<()> {
        crate::fsutil::write_atomic(path, &serde_json::to_string_pretty(self)?)
            .with_context(|| format!("writing allowlist {}", path.display()))
    }
}

fn validate_kms_app_id(raw: &str, context_desc: &str) -> Result<String> {
    let norm = norm_hex(raw);
    if norm.len() != 40 || hex::decode(&norm).is_err() {
        bail!("{context_desc} '{raw}': expected 20 hex-encoded bytes");
    }
    Ok(norm)
}

/// normalize a hex string for comparison: trim, drop a single `0x`/`0X`
/// prefix, lowercase. MUST stay in sync with `dstack-auth`'s `norm()` — the
/// webhook compares allowlist entries against KMS-supplied hashes with the same
/// rule, so a divergence here silently denies (or wrongly allows) apps.
pub fn norm_hex(s: &str) -> String {
    let s = s.trim();
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    s.to_lowercase()
}

/// register an app (id + compose hash) in the auth webhook's allowlist file,
/// so the KMS will issue keys to it. Read-modify-write; idempotent.
///
/// Holds an exclusive lock for the whole read-modify-write (so two concurrent
/// `dstack run`s can't clobber each other) and writes atomically (so a crash or
/// partial write can't leave torn JSON — which the webhook would read as
/// deny-all). The stored hash is normalized so the on-disk file can't
/// accumulate visually-distinct-but-equal entries.
pub fn register_app_in_allowlist(path: &Path, app_id: &str, compose_hash: &str) -> Result<()> {
    let _lock = crate::fsutil::lock_exclusive(path)?;
    let body = match std::fs::read_to_string(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => anyhow::bail!(
            "allowlist {} does not exist — run `dstackup install` first, or check the --allowlist path",
            path.display()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(e).with_context(|| {
                format!(
                    "reading allowlist {} (it is usually root-owned — run with sudo)",
                    path.display()
                )
            })
        }
        Err(e) => return Err(e).with_context(|| format!("reading allowlist {}", path.display())),
    };
    let mut allowlist: AllowlistFile =
        serde_json::from_str(&body).context("parsing allowlist json")?;
    let entry = allowlist
        .apps
        .entry(norm_hex(app_id))
        .or_insert_with(|| AllowlistAppEntry {
            allow_any_device: true,
            ..Default::default()
        });
    let norm = norm_hex(compose_hash);
    if !entry.compose_hashes.iter().any(|h| norm_hex(h) == norm) {
        entry.compose_hashes.push(norm);
    }
    allowlist.save(path)
}

/// Ensure the auth allowlist exists on disk without clobbering previously
/// registered apps, KMS identity, or root epochs on re-install.
///
/// If `path` does not exist yet, writes the initial allowlist rendered from
/// `cfg`. If it already exists, preserves existing fields and appends
/// `cfg.os_image_hash` to `osImages` when non-empty and not already present.
pub fn ensure_allowlist(path: &Path, cfg: &HostConfig) -> Result<()> {
    let _lock = crate::fsutil::lock_exclusive(path)?;
    match AllowlistFile::load_optional(path)? {
        Some(mut allowlist) => {
            if cfg.os_image_hash.is_empty() {
                return Ok(());
            }
            let target = norm_hex(&cfg.os_image_hash);
            if allowlist.os_images.iter().any(|s| norm_hex(s) == target) {
                return Ok(());
            }
            allowlist.os_images.push(cfg.os_image_hash.clone());
            allowlist.save(path)
        }
        None => crate::fsutil::write_atomic(path, &auth_allowlist_json(cfg))
            .with_context(|| format!("writing allowlist {}", path.display())),
    }
}

/// Active KMS identity and root public keys registered in `auth-allowlist.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredKmsRoot {
    /// Lowercase 40-char hex KMS app ID (`kmsContractAddr` without `0x`).
    pub kms_app_id: String,
    /// Active root epoch index (`currentRootEpoch`, defaulting to 0).
    pub current_epoch: usize,
    /// DER-encoded SubjectPublicKeyInfo of the active epoch's root CA key.
    pub ca_pubkey: Vec<u8>,
    /// SEC1 compressed secp256k1 public key of the active epoch.
    pub k256_pubkey: Vec<u8>,
}

/// Read the active registered KMS identity and root public keys from
/// `auth-allowlist.json`.
///
/// Returns `Ok(None)` when the allowlist does not exist yet or has not yet
/// registered both `kmsContractAddr` and `rootEpochs`. Fails closed if either
/// field is malformed, `currentRootEpoch` is out of range, or the active epoch
/// keys are missing/invalid hex.
pub fn read_registered_kms_root(path: &Path) -> Result<Option<RegisteredKmsRoot>> {
    let Some(allowlist) = AllowlistFile::load_optional(path)? else {
        return Ok(None);
    };
    let kms_app_id = allowlist
        .kms_contract_addr
        .as_deref()
        .map(norm_hex)
        .unwrap_or_default();
    let epochs = allowlist.root_epochs.as_deref().unwrap_or(&[]);
    if kms_app_id.is_empty() || epochs.is_empty() {
        return Ok(None);
    }
    let kms_app_id = validate_kms_app_id(
        &kms_app_id,
        &format!("allowlist {} has invalid kmsContractAddr", path.display()),
    )?;
    let current_epoch = allowlist.current_root_epoch.unwrap_or(0);
    let epoch = epochs.get(current_epoch).with_context(|| {
        format!(
            "allowlist {} sets currentRootEpoch={current_epoch}, but only {} root epoch(s) are registered",
            path.display(),
            epochs.len()
        )
    })?;
    let ca_hex = norm_hex(&epoch.ca_pubkey);
    if ca_hex.is_empty() {
        bail!("allowlist `rootEpochs[{current_epoch}].caPubkey` is missing or empty");
    }
    let k256_hex = norm_hex(&epoch.k256_pubkey);
    if k256_hex.is_empty() {
        bail!("allowlist `rootEpochs[{current_epoch}].k256Pubkey` is missing or empty");
    }
    let ca_pubkey = hex::decode(&ca_hex).with_context(|| {
        format!("allowlist `rootEpochs[{current_epoch}].caPubkey` is not valid hex")
    })?;
    let k256_pubkey = hex::decode(&k256_hex).with_context(|| {
        format!("allowlist `rootEpochs[{current_epoch}].k256Pubkey` is not valid hex")
    })?;
    Ok(Some(RegisteredKmsRoot {
        kms_app_id,
        current_epoch,
        ca_pubkey,
        k256_pubkey,
    }))
}

/// Fail fast before deploying a fresh KMS CVM if `auth-allowlist.json` already
/// registers `rootEpochs` or a conflicting `kmsContractAddr`.
///
/// Pass `expected_app_id = None` during preflight (before the KMS compose hash
/// is computed) to reject populated `rootEpochs` early; pass `Some(app_id)`
/// right before `CreateVm` to also catch a conflicting pre-set
/// `kmsContractAddr`.
///
/// A freshly bootstrapped KMS generates new root keys and stalls forever in
/// `wait_for_servable_epoch` before serving `GetMeta` if `rootEpochs` already
/// contains an earlier KMS's keys.
pub fn check_allowlist_ready_for_fresh_kms(
    path: &Path,
    expected_app_id: Option<&str>,
) -> Result<()> {
    let expected_norm = match expected_app_id {
        Some(id) => Some(validate_kms_app_id(id, "invalid KMS app ID")?),
        None => None,
    };
    let Some(allowlist) = AllowlistFile::load_optional(path)? else {
        return Ok(());
    };

    if let (Some(expected_norm), Some(existing)) = (
        expected_norm.as_deref(),
        allowlist.kms_contract_addr.as_deref(),
    ) {
        let existing_norm = norm_hex(existing);
        if !existing_norm.is_empty() && existing_norm != expected_norm {
            bail!(
                "allowlist {} already sets kmsContractAddr to {existing}, which conflicts \
                 with the new KMS app ID 0x{expected_norm}; clean up {} or run \
                 `dstackup destroy --purge` (wipes KMS keys) before deploying a fresh KMS CVM",
                path.display(),
                path.display()
            );
        }
    }

    if let Some(epochs) = allowlist.root_epochs.as_deref() {
        if !epochs.is_empty() {
            bail!(
                "allowlist {} already registers {} root epoch(s); a freshly bootstrapped KMS \
                 generates new root keys and cannot serve against existing rootEpochs — clean up \
                 {} or run `dstackup destroy --purge` (wipes KMS keys) before deploying a fresh \
                 KMS CVM",
                path.display(),
                epochs.len(),
                path.display()
            );
        }
    }

    if let Some(epoch) = allowlist.current_root_epoch.filter(|&e| e > 0) {
        bail!(
            "allowlist {} sets currentRootEpoch={epoch} without matching rootEpochs; clean up {} \
             or run `dstackup destroy --purge` (wipes KMS keys) before deploying a fresh KMS CVM",
            path.display(),
            path.display()
        );
    }

    Ok(())
}

/// Register the attested KMS app ID (`kmsContractAddr`) and bootstrap root
/// epoch 0 (`rootEpochs[0]`) in `auth-allowlist.json`.
///
/// Read-modify-write under an exclusive lock; idempotent when the allowlist
/// already records the exact same KMS app ID and epoch-0 keys (preserving any
/// later rotated epochs and `currentRootEpoch`), and refuses to overwrite a
/// conflicting identity or root key.
pub fn register_kms_root_epoch_in_allowlist(
    path: &Path,
    kms_app_id: &str,
    ca_pubkey: &[u8],
    k256_pubkey: &[u8],
) -> Result<()> {
    let norm_app_id = validate_kms_app_id(kms_app_id, "invalid KMS app ID")?;
    if ca_pubkey.is_empty() {
        bail!("KMS root CA public key must not be empty");
    }
    if k256_pubkey.is_empty() {
        bail!("KMS root k256 public key must not be empty");
    }

    let _lock = crate::fsutil::lock_exclusive(path)?;
    let mut allowlist = AllowlistFile::load_optional(path)?
        .with_context(|| format!("reading allowlist {}", path.display()))?;

    let formatted_addr = format!("0x{norm_app_id}");
    match allowlist.kms_contract_addr.as_deref() {
        Some(existing) if !norm_hex(existing).is_empty() => {
            if norm_hex(existing) != norm_app_id {
                bail!(
                    "allowlist {} already sets kmsContractAddr to {existing}, \
                     which does not match the attested KMS app ID {formatted_addr}",
                    path.display()
                );
            }
        }
        _ => {
            allowlist.kms_contract_addr = Some(formatted_addr);
        }
    }

    let ca_hex = hex::encode(ca_pubkey);
    let k256_hex = hex::encode(k256_pubkey);
    match allowlist.root_epochs.as_deref() {
        Some(epochs) if !epochs.is_empty() => {
            let existing_ca = norm_hex(&epochs[0].ca_pubkey);
            let existing_k256 = norm_hex(&epochs[0].k256_pubkey);
            if existing_ca != ca_hex || existing_k256 != k256_hex {
                bail!(
                    "allowlist {} already registers a different rootEpochs[0]; \
                     refusing to overwrite existing root keys",
                    path.display()
                );
            }
        }
        _ => {
            if let Some(epoch) = allowlist.current_root_epoch.filter(|&e| e > 0) {
                bail!(
                    "allowlist {} sets currentRootEpoch={epoch} with empty rootEpochs; \
                     refusing to register epoch 0 against an inconsistent currentRootEpoch",
                    path.display()
                );
            }
            allowlist.root_epochs = Some(vec![AllowlistRootEpoch {
                ca_pubkey: format!("0x{ca_hex}"),
                k256_pubkey: format!("0x{k256_hex}"),
                extra: serde_json::Map::new(),
            }]);
            allowlist.current_root_epoch = Some(0);
        }
    }

    allowlist.save(path)
}

/// Reject empty or explicitly pre-0.6.6 KMS container image tags.
///
/// `dstackup` renders the 0.6.6+ `[listeners.*]` + `core.keyring_dir` `kms.toml`
/// layout and registers root epoch 0 after bootstrap. Unversioned tags (such as
/// `latest` or custom local tags) and digest-only references are allowed; when a
/// digest (`@sha256:...`) is also present, the tag check is advisory.
pub fn validate_kms_image(image: &str) -> Result<()> {
    let image = image.trim();
    if image.is_empty() {
        bail!("--kms-image must not be empty");
    }
    let without_digest = image.split('@').next().unwrap_or(image);
    let last_segment = without_digest.rsplit('/').next().unwrap_or(without_digest);
    if let Some((_, tag)) = last_segment.split_once(':') {
        if let Some(parsed) = parse_semver(tag) {
            let ver = (parsed.major, parsed.minor, parsed.patch);
            let too_old = ver < MIN_KMS_VERSION || (ver == MIN_KMS_VERSION && parsed.is_prerelease);
            if too_old {
                bail!(
                    "--kms-image '{image}' targets KMS {}, which is older than \
                     {MIN_KMS_VERSION_STR}; dstackup requires KMS {MIN_KMS_VERSION_STR}+ for the \
                     [listeners.*] and core.keyring_dir config layout and root-epoch authorization",
                    parsed.display
                );
            }
        }
    }
    Ok(())
}

struct ParsedSemver<'a> {
    major: u64,
    minor: u64,
    patch: u64,
    is_prerelease: bool,
    display: &'a str,
}

fn parse_semver(tag: &str) -> Option<ParsedSemver<'_>> {
    let s = tag
        .strip_prefix('v')
        .or_else(|| tag.strip_prefix('V'))
        .unwrap_or(tag);
    let (major_str, rest) = s.split_once('.')?;
    if major_str.is_empty() || !major_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let minor_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if minor_len == 0 {
        return None;
    }
    let minor_str = &rest[..minor_len];
    let rest = &rest[minor_len..];
    let (patch, trailing) = if let Some(after_dot) = rest.strip_prefix('.') {
        let patch_len = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        if patch_len == 0 {
            return None;
        }
        (
            after_dot[..patch_len].parse().ok()?,
            &after_dot[patch_len..],
        )
    } else {
        (0, rest)
    };
    if !trailing.is_empty()
        && !matches!(trailing.as_bytes()[0], b'.' | b'-' | b'+' | b'_')
        && !trailing.as_bytes()[0].is_ascii_alphabetic()
    {
        return None;
    }
    let is_prerelease = !trailing.starts_with('+') && {
        let suffix = trailing.trim_start_matches(['-', '.', '_']);
        let alpha_len = suffix
            .bytes()
            .take_while(|b| b.is_ascii_alphabetic())
            .count();
        matches!(
            suffix[..alpha_len].to_ascii_lowercase().as_str(),
            "rc" | "alpha" | "beta" | "pre" | "dev"
        )
    };
    Some(ParsedSemver {
        major: major_str.parse().ok()?,
        minor: minor_str.parse().ok()?,
        patch,
        is_prerelease,
        display: s,
    })
}

/// public OS-image download URL template used by the KMS image-hash verifier.
pub const DEFAULT_IMAGE_DOWNLOAD_URL: &str =
    "https://download.dstack.org/os-images/mr_{OS_IMAGE_HASH}.tar.gz";

/// inputs that parameterize the rendered configs.
#[derive(Debug, Clone)]
pub struct HostConfig {
    /// URL the KMS-in-CVM uses to reach the host auth webhook
    /// (the host as seen from the CVM under user-mode networking, e.g.
    /// `http://10.0.2.2:8001`).
    pub auth_webhook_url: String,
    /// KMS bootstrap domain — the host address as seen from the CVM
    /// (e.g. `10.0.2.2`); the bootstrapped RPC cert is issued for this.
    pub kms_bootstrap_domain: String,
    /// OS image hash to allow apps to boot from (the measured guest image).
    pub os_image_hash: String,
    /// OS image download URL template (must contain `{OS_IMAGE_HASH}`).
    pub image_download_url: String,
    /// confidential-computing platform (selects SNP-specific KMS settings).
    pub platform: Platform,
    /// hex SHA-256 of the KMS admin token; the KMS refuses to start without
    /// an admin credential.
    pub kms_admin_token_hash: String,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            auth_webhook_url: "http://10.0.2.2:8001".to_string(),
            kms_bootstrap_domain: "10.0.2.2".to_string(),
            os_image_hash: String::new(),
            image_download_url: DEFAULT_IMAGE_DOWNLOAD_URL.to_string(),
            platform: Platform::Tdx,
            kms_admin_token_hash: String::new(),
        }
    }
}

/// render the single-node KMS config (lives at `/kms/kms.toml` inside the CVM).
pub fn kms_toml(cfg: &HostConfig) -> String {
    format!(
        r#"# generated by `dstackup install` — single-node KMS

[listeners.default.tls]
key = "/kms/certs/rpc.key"
certs = "/kms/certs/rpc.crt"

[listeners.guest]
address = "0.0.0.0"
port = 8000

# the key handover path a serving KMS requires; the token stays on the host.
[listeners.admin]
enabled = true
address = "127.0.0.1"
port = 8001
auth_token_hash = "{admin_token_hash}"

[listeners.onboard]
address = "0.0.0.0"
port = 8000

[core]
cert_dir = "/kms/certs"
# the root keys of every epoch; on the persistent kms-volume.
keyring_dir = "/kms/keyring"
# single-node: the KMS does not self-attest to its own auth API before
# bootstrap (it still attests the genesis keys via the guest agent, and app
# auth + per-app quote checks are unaffected).
enforce_self_authorization = false
{sev_snp}
[core.image]
cache_dir = "/kms/images"
download_url = "{download_url}"
download_timeout = "2m"

[core.metrics]
enabled = false

[core.auth_api]
type = "webhook"

[core.auth_api.webhook]
url = "{webhook_url}"

[core.onboard]
enabled = true
auto_bootstrap_domain = "{bootstrap_domain}"
"#,
        // AMD SEV-SNP gates EVERY key release (incl. the KMS's own bootstrap) on
        // `sev_snp_key_release`, which defaults to false — so it must be set on
        // SNP or the KMS refuses to release keys. Harmless/ignored on TDX.
        sev_snp = match cfg.platform {
            Platform::AmdSevSnp => "sev_snp_key_release = true\n",
            Platform::Tdx => "",
        },
        download_url = cfg.image_download_url,
        webhook_url = cfg.auth_webhook_url,
        bootstrap_domain = cfg.kms_bootstrap_domain,
        admin_token_hash = cfg.kms_admin_token_hash,
    )
}

/// render the host-side auth webhook allowlist.
///
/// single-node (no gateway): the OS image is allowed, the KMS `mrAggregated`
/// allowlist is empty (no replication; self-bootstrap is hands-off), and per-app
/// compose hashes are added by `dstack run`.
pub fn auth_allowlist_json(cfg: &HostConfig) -> String {
    let mut extra = serde_json::Map::new();
    extra.insert(
        "kms".to_string(),
        json!({
            "mrAggregated": [],
            "devices": [],
            "allowAnyDevice": true
        }),
    );
    let allowlist = AllowlistFile {
        os_images: if cfg.os_image_hash.is_empty() {
            Vec::new()
        } else {
            vec![cfg.os_image_hash.clone()]
        },
        extra,
        ..Default::default()
    };
    serde_json::to_string_pretty(&allowlist).unwrap_or_default()
}

/// default reproducibly-built KMS image, digest-pinned since it is measured into the
/// compose hash. It has to read the `[listeners.*]` layout `kms_toml` renders.
pub const DEFAULT_KMS_IMAGE: &str = "ghcr.io/dstack-tee/dstack-kms:0.6.7@sha256:693b7c80bad6f759a17f3cc62503eb1ef768852527d448dcfbbb9edb3e8f99f3";

/// Build the KMS app-compose manifest with an embedded `kms.toml` init script.
/// Select SGX local provisioning on TDX and native SNP provisioning on AMD.
pub fn kms_app_compose(kms_toml: &str, kms_image: &str, platform: Platform) -> String {
    let docker_compose = format!(
        r#"services:
  kms:
    image: {kms_image}
    volumes:
      - kms-volume:/kms
      - /var/run/dstack.sock:/var/run/dstack.sock
      - /dstack/kms-config/kms.toml:/kms/kms.toml:ro
    ports:
      - "8000:8000"
    restart: unless-stopped
    command: sh -c 'mkdir -p /kms/certs /kms/images && exec dstack-kms -c /kms/kms.toml'
volumes:
  kms-volume:
"#
    );
    let init_script = format!(
        "mkdir -p /dstack/kms-config\ncat > /dstack/kms-config/kms.toml <<'KMSTOML'\n{kms_toml}\nKMSTOML\ntrue\n"
    );
    let mut manifest = json!({
        "manifest_version": 2,
        "name": "dstack-kms",
        "runner": "docker-compose",
        "docker_compose_file": docker_compose,
        "init_script": init_script,
        "kms_enabled": false,
        "gateway_enabled": false,
        "local_key_provider_enabled": platform == Platform::Tdx,
        "public_logs": true,
        "public_sysinfo": true,
        "public_tcbinfo": true,
        "no_instance_id": false,
        "secure_time": false,
        "allowed_envs": []
    });
    if platform == Platform::AmdSevSnp {
        manifest["key_provider"] = json!("sev-snp");
    }
    // infallible pretty-print via Value's Display; see compose::build_app_compose.
    format!("{manifest:#}")
}

/// inputs for rendering `vmm.toml`. Defaults target a localhost dashboard and
/// reuse of an existing local key provider; the isolation knobs (ports, cid
/// range, prefix) let a fresh instance coexist with an existing VMM.
#[derive(Debug, Clone)]
pub struct VmmRender {
    /// Rocket endpoint for the dashboard + management API
    /// (e.g. `tcp:127.0.0.1:9080`, or `unix:<path>`).
    pub dashboard_addr: String,
    /// guest image directory.
    pub image_path: String,
    /// qemu binary path.
    pub qemu_path: String,
    /// run directory for the supervisor socket/pid/log.
    pub run_dir: String,
    /// VM storage directory (isolated per install; default `~/.dstack-vmm/vm`).
    pub vm_path: String,
    /// supervisor binary path.
    pub supervisor_exe: String,
    /// CID pool start (raise to coexist with an existing VMM).
    pub cid_start: u32,
    /// CID pool size.
    pub cid_pool_size: u32,
    /// host-api vsock port (raise to coexist with an existing VMM on 10000).
    pub host_api_port: u32,
    /// local key-provider address (reuse the running one).
    pub key_provider_addr: String,
    /// local key-provider port.
    pub key_provider_port: u32,
    /// Host-reachable KMS URL used by the VMM itself (e.g. `https://127.0.0.1:<port>`).
    pub kms_url: String,
    /// KMS URLs injected into app CVMs (the guest-visible KMS address).
    pub kms_urls: Vec<String>,
    /// confidential-computing platform (selects qemu/share-mode for the CVMs).
    pub platform: Platform,
    /// gate the management API behind a bearer/Basic token (`[auth] enabled`).
    pub auth_enabled: bool,
    /// the token accepted by the management API when `auth_enabled` is set.
    /// Empty renders `tokens = []`.
    pub auth_token: String,
}

impl Default for VmmRender {
    fn default() -> Self {
        Self {
            dashboard_addr: "tcp:127.0.0.1:9080".to_string(),
            image_path: "/var/lib/dstack/images".to_string(),
            qemu_path: "/usr/bin/qemu-system-x86_64".to_string(),
            run_dir: "/var/lib/dstack/run".to_string(),
            vm_path: "/var/lib/dstack/vm".to_string(),
            supervisor_exe: "/usr/bin/dstack-supervisor".to_string(),
            cid_start: 1000,
            cid_pool_size: 1000,
            host_api_port: 10000,
            key_provider_addr: "127.0.0.1".to_string(),
            key_provider_port: 3443,
            kms_url: String::new(),
            kms_urls: Vec::new(),
            platform: Platform::Tdx,
            auth_enabled: false,
            auth_token: String::new(),
        }
    }
}

/// render the host `vmm.toml`. Gateway is off (single-node direct-port
/// access); management-API auth is gated by `r.auth_enabled`/`r.auth_token`
/// (`dstackup install` generates a token and enables it). CVMs use user-mode
/// networking with host port mapping.
pub fn vmm_toml(r: &VmmRender) -> String {
    format!(
        r#"# generated by `dstackup install`

workers = 8
max_blocking = 64
ident = "dstack VMM"
temp_dir = "/tmp"
keep_alive = 10
log_level = "info"
address = "{dashboard_addr}"
reuse = true
kms_url = "{kms_url}"
event_buffer_size = 20
node_name = ""
run_path = "{vm_path}"

[image]
path = "{image_path}"
registry = ""

[cvm]
platform = "{platform}"
qemu_path = "{qemu_path}"
kms_urls = [{kms_urls}]
gateway_urls = []
pccs_url = ""
docker_registry = ""
cid_start = {cid_start}
cid_pool_size = {cid_pool_size}
max_allocable_vcpu = 20
max_allocable_memory_in_mb = 100_000
qmp_socket = true
user = ""
use_mrconfigid = {use_mrconfigid}
qemu_pci_hole64_size = 0
qemu_hotplug_off = true
host_share_mode = "{host_share_mode}"
qgs_port = 4050

# What an unconfigured 8090 serves: the dashboard, and the identity, version
# and health it publishes. Containers, logs, metrics and app-key attestation
# need a token. See docs/guest-api-auth.md.
[cvm.guest_agent_api]
anonymous_scopes = ["guest:dashboard", "guest:version", "guest:health", "guest:info"]

[cvm.product]
sys_vendor = "dstack"
product_name = "dstack"

[cvm.networking]
mode = "user"
net = "10.0.2.0/24"
dhcp_start = "10.0.2.10"
restrict = false

[cvm.port_mapping]
enabled = true
address = "127.0.0.1"
range = [
    {{ protocol = "tcp", from = 1, to = 20000 }},
]

[cvm.auto_restart]
enabled = true
interval = 20

[cvm.gpu]
enabled = false
listing = []
exclude = []
include = []
allow_attach_all = false

[gateway]
base_domain = "localhost"
port = 8082
agent_port = 8090

# management API auth. `dstackup install` generates a token and enables this
# so the VMM control surface (create/stop VM, UI, pRPC) is not exposed
# unauthenticated. Clients send `Authorization: Bearer <token>`.
[auth]
enabled = {auth_enabled}
tokens = [{auth_tokens}]

[supervisor]
exe = "{supervisor_exe}"
sock = "{run_dir}/supervisor.sock"
pid_file = "{run_dir}/supervisor.pid"
log_file = "{run_dir}/supervisor.log"
detached = true
auto_start = true

[host_api]
ident = "dstack VMM"
address = "vsock:2"
port = {host_api_port}

[key_provider]
enabled = {use_sgx_key_provider}
address = "{kp_addr}"
port = {kp_port}
"#,
        dashboard_addr = r.dashboard_addr,
        image_path = r.image_path,
        vm_path = r.vm_path,
        qemu_path = r.qemu_path,
        platform = r.platform.vmm_str(),
        // SNP CVMs share the host dir via a virtual disk (9p doesn't play with
        // SNP memory encryption) and bind measurements via mrconfigid.
        use_mrconfigid = r.platform == Platform::AmdSevSnp,
        host_share_mode = match r.platform {
            Platform::AmdSevSnp => "vhd",
            Platform::Tdx => "9p",
        },
        kms_url = r.kms_url,
        kms_urls = r
            .kms_urls
            .iter()
            .map(|u| format!("\"{u}\""))
            .collect::<Vec<_>>()
            .join(", "),
        cid_start = r.cid_start,
        cid_pool_size = r.cid_pool_size,
        supervisor_exe = r.supervisor_exe,
        run_dir = r.run_dir,
        host_api_port = r.host_api_port,
        kp_addr = r.key_provider_addr,
        kp_port = r.key_provider_port,
        use_sgx_key_provider = r.platform == Platform::Tdx,
        auth_enabled = r.auth_enabled,
        auth_tokens = if r.auth_token.is_empty() {
            String::new()
        } else {
            format!("\"{}\"", r.auth_token)
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmm_toml_is_valid_and_parameterized() {
        let r = VmmRender {
            dashboard_addr: "tcp:127.0.0.1:19080".into(),
            cid_start: 2000,
            host_api_port: 10001,
            kms_url: "https://127.0.0.1:13443".into(),
            auth_enabled: true,
            auth_token: "deadbeef".into(),
            ..Default::default()
        };
        let rendered = vmm_toml(&r);
        assert!(rendered.contains(r#"address = "tcp:127.0.0.1:19080""#));
        assert!(rendered.contains(r#"kms_url = "https://127.0.0.1:13443""#));
        assert!(rendered.contains("cid_start = 2000"));
        assert!(rendered.contains("port = 10001"));
        assert!(rendered.contains("enabled = true"));
        assert!(rendered.contains(r#"tokens = ["deadbeef"]"#));
        toml::from_str::<toml::Value>(&rendered).expect("vmm.toml must be valid TOML");
    }

    #[test]
    fn vmm_toml_port_mapping_allows_auto_picked_host_ports() {
        let rendered: toml::Value = toml::from_str(&vmm_toml(&VmmRender::default())).unwrap();
        let ranges = rendered["cvm"]["port_mapping"]["range"].as_array().unwrap();
        let covered = ranges.iter().any(|r| {
            r["protocol"].as_str() == Some("tcp")
                && r["from"].as_integer().unwrap()
                    <= i64::from(*crate::ports::AUTO_HOST_PORT_RANGE.start())
                && r["to"].as_integer().unwrap()
                    >= i64::from(*crate::ports::AUTO_HOST_PORT_RANGE.end())
        });
        assert!(
            covered,
            "port_mapping must cover ports::AUTO_HOST_PORT_RANGE"
        );
    }

    #[test]
    fn vmm_toml_auth_disabled_renders_empty_tokens() {
        let rendered = vmm_toml(&VmmRender::default());
        // default (no token) must still be valid TOML with an empty token list.
        assert!(rendered.contains("tokens = []"));
        let v: toml::Value = toml::from_str(&rendered).expect("vmm.toml must be valid TOML");
        assert_eq!(v["auth"]["enabled"].as_bool(), Some(false));
    }

    #[test]
    fn kms_toml_has_single_node_invariants() {
        let cfg = HostConfig {
            auth_webhook_url: "http://10.0.2.2:8001".into(),
            kms_bootstrap_domain: "10.0.2.2".into(),
            kms_admin_token_hash: "ab".repeat(32),
            ..Default::default()
        };
        let toml = kms_toml(&cfg);
        assert!(toml.contains("enforce_self_authorization = false"));
        let v: toml::Value = toml::from_str(&toml).unwrap();
        // the 0.6 KMS refuses to start on listener settings at their old
        // locations: [rpc], [core.admin], core.onboard.address/port.
        let top: Vec<&String> = v.as_table().unwrap().keys().collect();
        assert_eq!(top, ["core", "listeners"]);
        assert!(v["core"].get("admin").is_none());
        assert!(v["core"]["onboard"].get("address").is_none());
        assert!(v["core"]["onboard"].get("port").is_none());
        let listeners = &v["listeners"];
        assert_eq!(listeners["guest"]["port"].as_integer(), Some(8000));
        let admin = &listeners["admin"];
        assert_eq!(admin["enabled"].as_bool(), Some(true));
        assert_eq!(admin["address"].as_str(), Some("127.0.0.1"));
        assert_eq!(
            admin["auth_token_hash"].as_str(),
            Some("ab".repeat(32).as_str())
        );
        let tls = &listeners["default"]["tls"];
        assert_eq!(tls["key"].as_str(), Some("/kms/certs/rpc.key"));
        assert_eq!(tls["certs"].as_str(), Some("/kms/certs/rpc.crt"));
        // keep the root keys on the persistent kms-volume instead of /var/lib/kms.
        assert_eq!(v["core"]["keyring_dir"].as_str(), Some("/kms/keyring"));
        assert!(toml.contains(r#"auto_bootstrap_domain = "10.0.2.2""#));
        assert!(toml.contains(r#"type = "webhook""#));
        assert!(toml.contains(r#"url = "http://10.0.2.2:8001""#));
        // sanity: it parses as TOML.
        toml::from_str::<toml::Value>(&toml).expect("kms.toml must be valid TOML");
    }

    #[test]
    fn platform_specific_rendering() {
        // TDX defaults: no SNP key-release, 9p share, mrconfigid off, SGX provider.
        let tdx = kms_toml(&HostConfig::default());
        assert!(!tdx.contains("sev_snp_key_release"));
        toml::from_str::<toml::Value>(&tdx).expect("tdx kms.toml valid");
        let tdx_vmm = vmm_toml(&VmmRender::default());
        assert!(tdx_vmm.contains(r#"platform = "tdx""#));
        assert!(tdx_vmm.contains(r#"host_share_mode = "9p""#));
        assert!(tdx_vmm.contains("use_mrconfigid = false"));
        assert!(tdx_vmm.contains("[key_provider]\nenabled = true"));
        toml::from_str::<toml::Value>(&tdx_vmm).expect("tdx vmm.toml valid");
        assert!(kms_app_compose("x", "img", Platform::Tdx)
            .contains(r#""local_key_provider_enabled": true"#));

        // SNP: key-release gate set, vhd share, mrconfigid on, native sealing.
        let snp = kms_toml(&HostConfig {
            platform: Platform::AmdSevSnp,
            ..Default::default()
        });
        assert!(snp.contains("sev_snp_key_release = true"));
        assert!(!snp.contains("amd_kds_base_url"));
        toml::from_str::<toml::Value>(&snp).expect("snp kms.toml valid");
        let snp_vmm = vmm_toml(&VmmRender {
            platform: Platform::AmdSevSnp,
            ..Default::default()
        });
        assert!(snp_vmm.contains(r#"platform = "amd-sev-snp""#));
        assert!(snp_vmm.contains(r#"host_share_mode = "vhd""#));
        assert!(snp_vmm.contains("use_mrconfigid = true"));
        assert!(snp_vmm.contains("[key_provider]\nenabled = false"));
        toml::from_str::<toml::Value>(&snp_vmm).expect("snp vmm.toml valid");
        assert!(kms_app_compose("x", "img", Platform::AmdSevSnp)
            .contains(r#""local_key_provider_enabled": false"#));
        let snp_compose: serde_json::Value =
            serde_json::from_str(&kms_app_compose("x", "img", Platform::AmdSevSnp)).unwrap();
        assert_eq!(snp_compose["key_provider"], "sev-snp");
        assert_eq!(snp_compose["kms_enabled"], false);
    }

    #[test]
    fn allowlist_shape() {
        let cfg = HostConfig {
            os_image_hash: "0xabc".into(),
            ..Default::default()
        };
        let v: serde_json::Value = serde_json::from_str(&auth_allowlist_json(&cfg)).unwrap();
        assert_eq!(v["osImages"][0], "0xabc");
        assert_eq!(v["kms"]["mrAggregated"].as_array().unwrap().len(), 0);
        assert!(v["apps"].as_object().unwrap().is_empty());
    }

    #[test]
    fn validate_kms_image_requires_0_6_6_or_newer() {
        assert_eq!(
            MIN_KMS_VERSION_STR,
            format!(
                "{}.{}.{}",
                MIN_KMS_VERSION.0, MIN_KMS_VERSION.1, MIN_KMS_VERSION.2
            )
        );
        for ok in [
            DEFAULT_KMS_IMAGE,
            "ghcr.io/dstack-tee/dstack-kms:0.6.6",
            "ghcr.io/dstack-tee/dstack-kms:0.6.6-snp",
            "ghcr.io/dstack-tee/dstack-kms:0.6.6+build1",
            "ghcr.io/dstack-tee/dstack-kms:0.6.7-rc1",
            "ghcr.io/dstack-tee/dstack-kms:0.6.7-snp",
            "ghcr.io/dstack-tee/dstack-kms:v0.6.7@sha256:abcdef",
            "ghcr.io/dstack-tee/dstack-kms:0.7",
            "ghcr.io/dstack-tee/dstack-kms:1.0.0",
            "ghcr.io/dstack-tee/dstack-kms:latest",
            "localhost:5000/dstack-kms:dev",
            "localhost:5000/dstack-kms",
            "ghcr.io/dstack-tee/dstack-kms@sha256:693b7c80bad6f759a17f3cc62503eb1ef768852527d448dcfbbb9edb3e8f99f3",
        ] {
            validate_kms_image(ok).unwrap_or_else(|e| panic!("expected {ok} to be valid: {e}"));
        }

        for bad in [
            "",
            "   ",
            "ghcr.io/dstack-tee/dstack-kms:0.5.11",
            "ghcr.io/dstack-tee/dstack-kms:0.5.11@sha256:abcdef",
            "ghcr.io/dstack-tee/dstack-kms:v0.5.8",
            "ghcr.io/dstack-tee/dstack-kms:0.5",
            "ghcr.io/dstack-tee/dstack-kms:0.5.0-rc1",
            "ghcr.io/dstack-tee/dstack-kms:0.4.2",
            "ghcr.io/dstack-tee/dstack-kms:0.6",
            "ghcr.io/dstack-tee/dstack-kms:0.6.0",
            "ghcr.io/dstack-tee/dstack-kms:0.6.4",
            "ghcr.io/dstack-tee/dstack-kms:0.6.5",
            "ghcr.io/dstack-tee/dstack-kms:0.6.5snp",
            "ghcr.io/dstack-tee/dstack-kms:v0.6.5-rc1",
            "ghcr.io/dstack-tee/dstack-kms:0.6.5@sha256:abcdef",
            "ghcr.io/dstack-tee/dstack-kms:0.6.6-rc1",
            "ghcr.io/dstack-tee/dstack-kms:0.6.6-alpha",
            "ghcr.io/dstack-tee/dstack-kms:0.6.6-beta.2",
            "ghcr.io/dstack-tee/dstack-kms:v0.6.6rc1",
            "localhost:5000/dstack-kms:0.5.11",
        ] {
            assert!(
                validate_kms_image(bad).is_err(),
                "expected {bad} to be rejected"
            );
        }

        let err = validate_kms_image("ghcr.io/dstack-tee/dstack-kms:0.6")
            .unwrap_err()
            .to_string();
        assert!(err.contains("KMS 0.6,"), "unexpected error: {err}");
    }

    #[test]
    fn register_kms_root_epoch_writes_is_idempotent_and_rejects_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth-allowlist.json");
        let cfg = HostConfig {
            os_image_hash: "0xaa".into(),
            ..Default::default()
        };
        ensure_allowlist(&path, &cfg).unwrap();
        assert!(read_registered_kms_root(&path).unwrap().is_none());

        let kms_id = "11".repeat(20);
        let ca = [0x30u8; 48];
        let k256 = [0x02u8; 33];
        register_kms_root_epoch_in_allowlist(&path, &kms_id, &ca, &k256).unwrap();
        assert!(read_registered_kms_root(&path).unwrap().is_some());

        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(v["kmsContractAddr"], format!("0x{kms_id}"));
        assert_eq!(v["currentRootEpoch"], 0);
        assert_eq!(v["rootEpochs"].as_array().unwrap().len(), 1);
        assert_eq!(
            v["rootEpochs"][0]["caPubkey"],
            format!("0x{}", hex::encode(ca))
        );
        assert_eq!(
            v["rootEpochs"][0]["k256Pubkey"],
            format!("0x{}", hex::encode(k256))
        );

        // Idempotent re-registration succeeds and preserves rotated epochs.
        let mut rotated = v.clone();
        rotated["rootEpochs"]
            .as_array_mut()
            .unwrap()
            .push(json!({"caPubkey": "0xbb", "k256Pubkey": "0xcc"}));
        rotated["currentRootEpoch"] = json!(1);
        std::fs::write(&path, serde_json::to_string_pretty(&rotated).unwrap()).unwrap();
        register_kms_root_epoch_in_allowlist(&path, &format!("0x{kms_id}"), &ca, &k256).unwrap();
        let after: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(after["rootEpochs"].as_array().unwrap().len(), 2);
        assert_eq!(after["currentRootEpoch"], 1);

        // Conflicting KMS app ID or epoch-0 keys are rejected.
        assert!(register_kms_root_epoch_in_allowlist(&path, &"22".repeat(20), &ca, &k256).is_err());
        assert!(
            register_kms_root_epoch_in_allowlist(&path, &kms_id, &[0x31u8; 48], &k256).is_err()
        );
        assert!(register_kms_root_epoch_in_allowlist(&path, &kms_id, &ca, &[0x03u8; 33]).is_err());
    }

    #[test]
    fn ensure_allowlist_preserves_registered_state_and_merges_os_images() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth-allowlist.json");
        ensure_allowlist(
            &path,
            &HostConfig {
                os_image_hash: "0xaa".into(),
                ..Default::default()
            },
        )
        .unwrap();
        register_kms_root_epoch_in_allowlist(&path, &"11".repeat(20), &[0x30; 48], &[0x02; 33])
            .unwrap();
        register_app_in_allowlist(&path, &"33".repeat(20), &"44".repeat(32)).unwrap();

        // Re-running with a new OS image appends it without wiping apps, KMS roots,
        // or unknown policy fields.
        let mut with_policy: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        with_policy["allowedTcbStatuses"] = json!(["UpToDate"]);
        with_policy["apps"]["33".repeat(20)]["currentAppEpoch"] = json!(2);
        std::fs::write(&path, serde_json::to_string_pretty(&with_policy).unwrap()).unwrap();

        ensure_allowlist(
            &path,
            &HostConfig {
                os_image_hash: "0xbb".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(v["osImages"], json!(["0xaa", "0xbb"]));
        assert_eq!(v["kmsContractAddr"], format!("0x{}", "11".repeat(20)));
        assert_eq!(v["rootEpochs"].as_array().unwrap().len(), 1);
        assert_eq!(v["allowedTcbStatuses"], json!(["UpToDate"]));
        assert_eq!(v["kms"]["allowAnyDevice"], json!(true));
        assert_eq!(v["apps"]["33".repeat(20)]["currentAppEpoch"], json!(2));
    }

    #[test]
    fn check_allowlist_ready_for_fresh_kms_rejects_populated_roots_or_conflicting_addr() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth-allowlist.json");
        let kms_id = "11".repeat(20);
        let other_id = "22".repeat(20);

        // Missing or fresh allowlist is ready (both preflight and pre-CreateVm).
        check_allowlist_ready_for_fresh_kms(&path, None).unwrap();
        check_allowlist_ready_for_fresh_kms(&path, Some(&kms_id)).unwrap();
        ensure_allowlist(&path, &HostConfig::default()).unwrap();
        check_allowlist_ready_for_fresh_kms(&path, None).unwrap();
        check_allowlist_ready_for_fresh_kms(&path, Some(&kms_id)).unwrap();

        // Conflicting kmsContractAddr without rootEpochs is rejected once expected_app_id is known.
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&json!({
                "kmsContractAddr": format!("0x{other_id}"),
                "apps": {}
            }))
            .unwrap(),
        )
        .unwrap();
        check_allowlist_ready_for_fresh_kms(&path, None).unwrap();
        let err = check_allowlist_ready_for_fresh_kms(&path, Some(&kms_id))
            .unwrap_err()
            .to_string();
        assert!(err.contains("kmsContractAddr"), "unexpected error: {err}");
        assert!(err.contains("destroy --purge"), "unexpected error: {err}");

        // Populated rootEpochs is rejected immediately in preflight (None) and before CreateVm.
        std::fs::write(&path, auth_allowlist_json(&HostConfig::default())).unwrap();
        register_kms_root_epoch_in_allowlist(&path, &kms_id, &[0x30; 48], &[0x02; 33]).unwrap();
        for expected in [None, Some(kms_id.as_str())] {
            let err = check_allowlist_ready_for_fresh_kms(&path, expected)
                .unwrap_err()
                .to_string();
            assert!(err.contains("rootEpochs"), "unexpected error: {err}");
            assert!(err.contains("destroy --purge"), "unexpected error: {err}");
        }

        // Nonzero currentRootEpoch with empty rootEpochs is rejected in preflight and registration.
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&json!({
                "currentRootEpoch": 1,
                "rootEpochs": [],
                "apps": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let err = check_allowlist_ready_for_fresh_kms(&path, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("currentRootEpoch"), "unexpected error: {err}");
        assert!(
            register_kms_root_epoch_in_allowlist(&path, &kms_id, &[0x30; 48], &[0x02; 33]).is_err()
        );
    }

    #[test]
    fn read_registered_kms_root_tracks_current_epoch_and_rejects_invalid_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth-allowlist.json");
        let kms_id = "11".repeat(20);
        let ca0 = vec![0x30u8; 48];
        let k256_0 = vec![0x02u8; 33];
        let ca1 = vec![0x31u8; 48];
        let k256_1 = vec![0x03u8; 33];

        assert_eq!(read_registered_kms_root(&path).unwrap(), None);
        ensure_allowlist(&path, &HostConfig::default()).unwrap();
        assert_eq!(read_registered_kms_root(&path).unwrap(), None);

        register_kms_root_epoch_in_allowlist(&path, &kms_id, &ca0, &k256_0).unwrap();
        assert_eq!(
            read_registered_kms_root(&path).unwrap(),
            Some(RegisteredKmsRoot {
                kms_app_id: kms_id.clone(),
                current_epoch: 0,
                ca_pubkey: ca0.clone(),
                k256_pubkey: k256_0.clone(),
            })
        );

        // When rotated to epoch 1, read_registered_kms_root returns epoch 1.
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&json!({
                "kmsContractAddr": format!("0x{kms_id}"),
                "currentRootEpoch": 1,
                "rootEpochs": [
                    { "caPubkey": format!("0x{}", hex::encode(&ca0)), "k256Pubkey": format!("0x{}", hex::encode(&k256_0)) },
                    { "caPubkey": format!("0x{}", hex::encode(&ca1)), "k256Pubkey": format!("0x{}", hex::encode(&k256_1)) }
                ],
                "apps": {}
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            read_registered_kms_root(&path).unwrap(),
            Some(RegisteredKmsRoot {
                kms_app_id: kms_id.clone(),
                current_epoch: 1,
                ca_pubkey: ca1,
                k256_pubkey: k256_1,
            })
        );

        // Out-of-range currentRootEpoch fails closed.
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&json!({
                "kmsContractAddr": format!("0x{kms_id}"),
                "currentRootEpoch": 2,
                "rootEpochs": [
                    { "caPubkey": format!("0x{}", hex::encode(&ca0)), "k256Pubkey": format!("0x{}", hex::encode(&k256_0)) }
                ],
                "apps": {}
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(read_registered_kms_root(&path).is_err());
    }
}
