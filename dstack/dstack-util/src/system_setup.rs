// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Display,
    io::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::Deref,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    str::FromStr,
    time::Duration,
};

use anyhow::{anyhow, bail, ensure, Context, Result};
use dstack_attest::{default_verifier, emit_runtime_event, set_runtime_event_version};
use dstack_kms_rpc as rpc;
use dstack_types::{
    gpu_policy_hash,
    shared_filenames::{
        APP_COMPOSE, APP_KEYS, DECRYPTED_ENV, DECRYPTED_ENV_JSON, ENCRYPTED_ENV,
        HOST_SHARED_DIR_NAME, INSTANCE_INFO, SEALED_ENV, SYS_CONFIG, USER_CONFIG,
    },
    GpuPolicy, InstanceInfo, KeyProvider, KeyProviderInfo, GPU_ATTESTATION_OUTPUT,
    PPCIE_ATTESTATION_OUTPUT,
};
use fs_err as fs;
use http_client::https::{HttpsClient, HttpsConnection};
use luks::{
    is_luks_header_area_blank, load_luks_header, luks_format_command, sync_luks_epochs,
    write_luks_epochs,
};
use ra_rpc::{client::RaClientConfig, Attestation};
use ra_tls::{
    attestation::{detect_tee_variant, AttestationVerifier, QuoteContentType, TeeVariant},
    cert::{generate_self_signed_ra_cert, CertConfigV2, CertSigningRequestV2, Csr},
    traits::CertExt,
};
use rand::Rng as _;
use safe_write::{safe_write, safe_write_with_mode};
use scopeguard::defer;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::{
    cmd_show_mrs,
    crypto::dh_decrypt,
    gen_app_keys_from_seed,
    host_api::HostApi,
    host_shared::{mount_host_shared, unmount_host_shared},
    utils::{
        deserialize_json_file, sha256, sha256_file, AppCompose, AppKeys, KeyProviderKind, SysConfig,
    },
};
use cert_client::{request_app_keys, CertRequestClient};
use cmd_lib::run_fun as cmd;
use dstack_api_auth::jwt;
use dstack_gateway_rpc::{
    gateway_client::GatewayClient,
    wg_key_proof,
    wg_preshared_key::{WgPresharedKey, WG_PRESHARED_KEY_LEN},
    InfoResponse, PortAttrs as RpcPortAttrs, PortPolicy as RpcPortPolicy, RegisterCvmRequest,
    RegisterCvmResponse, WgKeyProof, WireGuardConfig, WireGuardPeer,
};
use ra_tls::rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
use serde_json::Value;
use tpm_attest::{self as tpm, TpmContext};

fn attestation_verifier(sys_config: &SysConfig) -> Result<Arc<AttestationVerifier>> {
    Ok(Arc::new(default_verifier(&sys_config.collateral_urls())?))
}

async fn sign_cert_request(
    cert_client: &CertRequestClient,
    key: &KeyPair,
    config: CertConfigV2,
) -> Result<Vec<String>> {
    let pubkey = key.public_key_der();
    let report_data = QuoteContentType::RaTlsCert.to_report_data(&pubkey);
    let attestation = Attestation::quote(&report_data)
        .context("Failed to get quote for cert pubkey")?
        .into_versioned();
    let csr = CertSigningRequestV2 {
        confirm: "please sign cert:".to_string(),
        pubkey,
        config,
        attestation,
    };
    let signature = csr.signed_by(key).context("Failed to sign the CSR")?;
    cert_client
        .sign_csr(&csr, &signature)
        .await
        .context("Failed to sign the CSR")
}

mod config_id_verifier;
mod luks;
mod sealed_env;
mod snp;
mod tdx_seal;

#[cfg(test)]
use sealed_env::seal_env;
use sealed_env::{env_crypt_key, seal_env_at_epochs, sealed_env_info_at_epochs, SealedEnv};

#[derive(clap::Parser)]
/// Prepare full disk encryption
pub struct SetupArgs {
    /// dstack work directory
    #[arg(long)]
    work_dir: PathBuf,
    /// Hard disk device
    #[arg(long)]
    device: PathBuf,
    /// The FS mount point
    #[arg(long)]
    mount_point: PathBuf,
}

#[derive(clap::Parser)]
/// Refresh dstack gateway configuration
pub struct GatewayRefreshArgs {
    /// dstack work directory
    #[arg(long)]
    work_dir: PathBuf,
    /// Force reconfiguration even if config unchanged
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Default)]
enum FsType {
    #[default]
    Zfs,
    Ext4,
}

impl Display for FsType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FsType::Zfs => write!(f, "zfs"),
            FsType::Ext4 => write!(f, "ext4"),
        }
    }
}

impl FromStr for FsType {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "zfs" => Ok(FsType::Zfs),
            "ext4" => Ok(FsType::Ext4),
            _ => bail!("Invalid filesystem type: {s}, supported types: zfs, ext4"),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct DstackOptions {
    storage_encrypted: bool,
    storage_fs: FsType,
    storage_discard: bool,
}

fn parse_dstack_cmdline(cmdline: &str) -> Result<DstackOptions> {
    let mut options = DstackOptions {
        storage_encrypted: true, // Default to encryption enabled
        storage_fs: FsType::Zfs, // Default to ZFS
        storage_discard: true,   // Reclaim unused blocks from sparse host images
    };

    for param in cmdline.split_whitespace() {
        if let Some(value) = param.strip_prefix("dstack.storage_encrypted=") {
            match value {
                "0" | "false" | "no" | "off" => options.storage_encrypted = false,
                "1" | "true" | "yes" | "on" => options.storage_encrypted = true,
                _ => {
                    bail!("Invalid value for dstack.storage_encrypted: {value}");
                }
            }
        } else if let Some(value) = param.strip_prefix("dstack.storage_fs=") {
            options.storage_fs = value.parse().context("Failed to parse dstack.storage_fs")?;
        }
    }
    Ok(options)
}

fn parse_dstack_options(shared: &HostShared) -> Result<DstackOptions> {
    let cmdline = fs::read_to_string("/proc/cmdline").context("Failed to read /proc/cmdline")?;
    let mut options = parse_dstack_cmdline(&cmdline)?;
    if let Some(fs) = &shared.app_compose.storage_fs {
        options.storage_fs = fs.parse().context("Failed to parse storage_fs")?;
    }
    options.storage_discard = shared.app_compose.storage_discard;
    Ok(options)
}

#[derive(Clone)]
pub struct HostShareDir {
    base_dir: PathBuf,
}

impl Deref for HostShareDir {
    type Target = PathBuf;
    fn deref(&self) -> &Self::Target {
        &self.base_dir
    }
}

impl From<&Path> for HostShareDir {
    fn from(host_shared_dir: &Path) -> Self {
        Self::new(host_shared_dir)
    }
}

impl HostShareDir {
    fn new(host_shared_dir: impl AsRef<Path>) -> Self {
        Self {
            base_dir: host_shared_dir.as_ref().to_path_buf(),
        }
    }

    fn app_compose_file(&self) -> PathBuf {
        self.base_dir.join(APP_COMPOSE)
    }

    fn encrypted_env_file(&self) -> PathBuf {
        self.base_dir.join(ENCRYPTED_ENV)
    }

    fn sealed_env_file(&self) -> PathBuf {
        self.base_dir.join(SEALED_ENV)
    }

    fn sys_config_file(&self) -> PathBuf {
        self.base_dir.join(SYS_CONFIG)
    }

    fn instance_info_file(&self) -> PathBuf {
        self.base_dir.join(INSTANCE_INFO)
    }

    fn user_config_file(&self) -> PathBuf {
        self.base_dir.join(USER_CONFIG)
    }
}

fn env_file_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(true),
        Ok(_) => bail!("env {} is not a regular file", path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => {
            Err(error).with_context(|| format!("failed to inspect env {}", path.display()))
        }
    }
}

fn read_optional_env(path: &Path) -> Result<Option<Vec<u8>>> {
    if !env_file_exists(path)? {
        return Ok(None);
    }
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("failed to read env {}", path.display())),
    }
}

struct HostShared {
    dir: HostShareDir,
    sys_config: SysConfig,
    app_compose: AppCompose,
    encrypted_env: Vec<u8>,
    sealed_env: Option<Vec<u8>>,
    instance_info: InstanceInfo,
}

impl HostShared {
    fn load(host_shared_dir: impl Into<HostShareDir>) -> Result<Self> {
        let host_shared_dir = host_shared_dir.into();
        let sys_config = deserialize_json_file(host_shared_dir.sys_config_file())?;
        let app_compose = deserialize_json_file(host_shared_dir.app_compose_file())?;
        let instance_info_file = host_shared_dir.instance_info_file();
        let instance_info = if fs::exists(&instance_info_file)? {
            deserialize_json_file(instance_info_file)?
        } else {
            InstanceInfo::default()
        };
        let sealed_env = read_optional_env(&host_shared_dir.sealed_env_file())?;
        let encrypted_env = if sealed_env.is_some() {
            Vec::new()
        } else {
            read_optional_env(&host_shared_dir.encrypted_env_file())?.unwrap_or_default()
        };
        Ok(Self {
            dir: host_shared_dir.clone(),
            sys_config,
            app_compose,
            encrypted_env,
            sealed_env,
            instance_info,
        })
    }

    fn copy(host_shared_dir: &Path, host_shared_copy_dir: &Path) -> Result<HostShared> {
        info!("Mounting host-shared");
        mount_host_shared(host_shared_dir)?;
        Self::copy_files(host_shared_dir, host_shared_copy_dir)?;
        info!("Unmounting host-shared");
        unmount_host_shared(host_shared_dir)?;
        HostShared::load(host_shared_copy_dir)
    }

    fn copy_files(host_shared_dir: &Path, host_shared_copy_dir: &Path) -> Result<()> {
        const SZ_1KB: u64 = 1024;
        const SZ_1MB: u64 = 1024 * SZ_1KB;

        let copy = |src: &str, max_size: u64, ignore_missing: bool| -> Result<()> {
            let src_path = host_shared_dir.join(src);
            let dst_path = host_shared_copy_dir.join(src);
            if !fs::exists(&src_path)? {
                if ignore_missing {
                    return Ok(());
                }
                bail!("Source file {src} does not exist");
            }
            use fs::os::unix::fs::OpenOptionsExt;
            use std::io::Read;
            // O_NONBLOCK: opening a FIFO on the host share must not block the boot.
            let src_io = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(src_path)?;
            if !src_io.metadata()?.is_file() {
                bail!("Source file {src} is not a regular file");
            }
            let mut dst_io = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(dst_path)?;
            let copied = std::io::copy(&mut src_io.take(max_size + 1), &mut dst_io)?;
            if copied > max_size {
                bail!("Source file {src} is too large, max size is {max_size} bytes");
            }
            Ok(())
        };
        cmd! {
            mkdir -p $host_shared_copy_dir;
            info "Copying host-shared files";
        }?;
        copy(APP_COMPOSE, SZ_1MB * 50, false)?;
        copy(SYS_CONFIG, SZ_1KB * 32, false)?;
        copy(INSTANCE_INFO, SZ_1KB * 10, true)?;
        if env_file_exists(&host_shared_dir.join(SEALED_ENV))? {
            copy(SEALED_ENV, SZ_1KB * 384, false)?;
        } else {
            match fs::remove_file(host_shared_copy_dir.join(SEALED_ENV)) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("failed to remove stale sealed env copy"),
            }
            copy(ENCRYPTED_ENV, SZ_1KB * 256, true)?;
        }
        copy(USER_CONFIG, SZ_1MB * 50, true)?;
        Ok(())
    }
}

const GATEWAY_CACHE_PATH: &str = "/run/dstack/gateway-cache.json";
const GATEWAY_CACHE_PREFIX: &str = "/run/dstack/gateway-cache-";
/// Certificate validity period in seconds (10 days)
const CERT_VALIDITY_SECS: u64 = 10 * 24 * 3600;
const MAX_SUPPORTED_MANIFEST_VERSION: u32 = 3;
const MANIFEST_VERSION_3: u32 = 3;

#[derive(Serialize, Deserialize, Clone)]
struct GatewayKeyStore {
    /// Client certificate chain
    client_cert: String,
    /// Client certificate chain with quote
    client_cert_with_quote: String,
    /// Client private key
    client_key: String,
    /// Certificate expiry time as seconds since UNIX epoch
    cert_not_after: u64,
    /// WireGuard private key
    wg_sk: String,
    /// WireGuard public key
    wg_pk: String,
    /// WireGuard pre-shared key sent with registrations to this cluster over
    /// post-quantum TLS, and set on its peers once the gateway says it uses it.
    /// Kept with the WireGuard key, so it changes only when that does.
    ///
    /// `Option` only so a cache without one still loads; every store this
    /// build makes has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wg_psk: Option<WgPresharedKey>,
    /// The gateway URL that last accepted a registration for this cluster.
    ///
    /// Tried first on the next refresh. Without it the list is walked in
    /// configured order every time, which is sticky in the wrong way: every CVM
    /// piles onto the first URL, and when that one has an outage the whole
    /// fleet moves to the second and then moves *back* the moment the first
    /// recovers. Each of those moves rewrites the instance record from a
    /// different node's memory, which is exactly what loses per-instance state
    /// that only lives there.
    ///
    /// Scoped to a boot, because the cache is on tmpfs. That is the right
    /// scope: a boot regenerates the WireGuard key and re-registers from
    /// scratch anyway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_url: Option<String>,
}

/// Freshly issued client certificate material for [`GatewayKeyStore::renewed`].
struct IssuedClientCerts {
    client_cert: String,
    client_cert_with_quote: String,
    client_key: String,
    cert_not_after: u64,
}

impl GatewayKeyStore {
    /// The store a certificate renewal produces: fresh certificates plus
    /// everything the renewal must carry over from the previous cache — the
    /// WireGuard identity, because the gateway maps this peer by its public
    /// key, and the registration preference, because the renewed store is
    /// saved over the cache before the per-cluster loop reads the preference
    /// back, so dropping it here would drop it on disk too and drift the
    /// fleet back onto the first configured URL at every renewal.
    fn renewed(
        cache: Option<Self>,
        generate_wg: impl FnOnce() -> Result<(String, String)>,
        certs: IssuedClientCerts,
    ) -> Result<Self> {
        let (wg_sk, wg_pk, wg_psk, last_url) = match cache {
            Some(cache) => {
                info!("reusing cached WireGuard keys");
                (cache.wg_sk, cache.wg_pk, cache.wg_psk, cache.last_url)
            }
            None => {
                let (wg_sk, wg_pk) = generate_wg()?;
                (wg_sk, wg_pk, None, None)
            }
        };
        let wg_psk = match wg_psk {
            Some(psk) => psk,
            None => generate_wg_psk()?,
        };
        Ok(Self {
            client_cert: certs.client_cert,
            client_cert_with_quote: certs.client_cert_with_quote,
            client_key: certs.client_key,
            cert_not_after: certs.cert_not_after,
            wg_sk,
            wg_pk,
            wg_psk: Some(wg_psk),
            last_url,
        })
    }

    fn load_from(path: &Path) -> Option<Self> {
        let content = match fs::read_to_string(path) {
            Ok(content) => content,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
            Err(err) => {
                warn!("failed to read the gateway cache, re-registering: {err}");
                return None;
            }
        };
        serde_json::from_str(&content)
            .inspect_err(|err| warn!("malformed gateway cache, re-registering: {err}"))
            .ok()
    }

    fn load_from_default() -> Option<Self> {
        Self::load_from(Path::new(GATEWAY_CACHE_PATH))
    }

    fn save_to(&self, path: &Path) -> Result<()> {
        let content = serde_json::to_string(self).context("Failed to serialize gateway cache")?;
        safe_write_with_mode(path, &content, 0o600).context("Failed to write gateway cache")?;
        Ok(())
    }

    fn save_to_default(&self) -> Result<()> {
        self.save_to(Path::new(GATEWAY_CACHE_PATH))
    }

    fn is_cert_valid_at(&self, now: u64) -> bool {
        // Valid if at least 10 minutes remaining.
        now.saturating_add(600) < self.cert_not_after
    }

    fn is_cert_valid(&self) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.is_cert_valid_at(now)
    }
}

fn gateway_rpc_url(base: &str) -> String {
    let base = base.trim_end_matches('/');
    if base.ends_with("/prpc") {
        base.to_string()
    } else {
        format!("{base}/prpc")
    }
}

#[derive(Debug)]
struct GatewayTarget {
    name: String,
    urls: Vec<String>,
}

struct PreparedGatewayCluster {
    name: String,
    index: usize,
    key_store: GatewayKeyStore,
    response: RegisterCvmResponse,
}

fn wireguard_endpoint_hosts(config: &str) -> Result<Vec<String>> {
    config
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Endpoint = "))
        .map(|endpoint| {
            endpoint
                .rsplit_once(':')
                .map(|(host, _)| host.trim_matches(['[', ']']).to_string())
                .context("invalid WireGuard endpoint")
        })
        .collect()
}

/// The packet filters that take a WireGuard endpoint host as a source. A name
/// goes to both, because `wg` may pick an address of either family for it.
fn wireguard_endpoint_filters(host: &str) -> &'static [&'static str] {
    match host.parse() {
        Ok(IpAddr::V4(_)) => &["iptables"],
        Ok(IpAddr::V6(_)) => &["ip6tables"],
        Err(_) => &["iptables", "ip6tables"],
    }
}

// The gateway's WireGuard fields are rendered into a wg-quick config, and
// wg-quick runs its `PreUp`/`PostUp` hooks as root. Accept only values that
// cannot carry config syntax, so the gateway cannot inject lines.
fn parse_wg_ip(ip: &str) -> Result<Ipv4Addr> {
    ip.parse()
        .with_context(|| format!("invalid WireGuard address: {ip:?}"))
}

/// Generate a fresh WireGuard pre-shared key.
fn generate_wg_psk() -> Result<WgPresharedKey> {
    let mut bytes = [0u8; WG_PRESHARED_KEY_LEN];
    getrandom::fill(&mut bytes).context("failed to generate the WireGuard preshared key")?;
    WgPresharedKey::from_bytes(&bytes)
}

/// The `wg-quick` config for one cluster, from its key store and the
/// registration's answer.
///
/// The pre-shared key is set exactly when the gateway says it stored it: every
/// node of the cluster then expects it, and every node expects none otherwise.
fn render_wireguard_config(
    key_store: &GatewayKeyStore,
    listen_port: u16,
    mut wg_info: WireGuardConfig,
) -> Result<String> {
    let preshared_key = if wg_info.use_preshared_key {
        let psk = key_store
            .wg_psk
            .as_ref()
            .context("the gateway uses a WireGuard preshared key this CVM did not send")?;
        Some(psk.to_base64())
    } else {
        None
    };
    wg_info.servers.sort_by(|a, b| a.pk.cmp(&b.pk));
    let client_ip = parse_wg_ip(&wg_info.client_ip)?;
    let mut config = format!(
        "[Interface]\nPrivateKey = {}\nListenPort = {listen_port}\nAddress = {client_ip}/32\n\n",
        key_store.wg_sk
    );
    for WireGuardPeer { pk, ip, endpoint } in &wg_info.servers {
        let pk = parse_wg_public_key(pk)?;
        let ip = parse_wg_ip(ip.split('/').next().unwrap_or_default())?;
        let endpoint = validate_wg_endpoint(endpoint)?;
        config.push_str(&format!("[Peer]\nPublicKey = {pk}\n"));
        if let Some(psk) = &preshared_key {
            config.push_str(&format!("PresharedKey = {psk}\n"));
        }
        config.push_str(&format!(
            "AllowedIPs = {ip}/32\nEndpoint = {endpoint}\nPersistentKeepalive = 25\n"
        ));
    }
    Ok(config)
}

fn parse_wg_public_key(key: &str) -> Result<String> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let decoded = STANDARD
        .decode(key)
        .ok()
        .filter(|decoded| decoded.len() == 32)
        .with_context(|| format!("invalid WireGuard public key: {key:?}"))?;
    Ok(STANDARD.encode(decoded))
}

fn validate_wg_endpoint(endpoint: &str) -> Result<&str> {
    let valid = endpoint.rsplit_once(':').is_some_and(|(host, port)| {
        let host_ok = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            Some(v6) => v6.parse::<Ipv6Addr>().is_ok(),
            None => {
                !host.is_empty()
                    && host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
            }
        };
        host_ok && port.parse::<u16>().is_ok()
    });
    if !valid {
        bail!("invalid WireGuard endpoint: {endpoint:?}");
    }
    Ok(endpoint)
}

fn remove_partial_wireguard_config(path: &str, cluster: &str) {
    if let Err(error) = fs::remove_file(path) {
        if error.kind() != std::io::ErrorKind::NotFound {
            warn!(
                cluster = cluster,
                "failed to remove partially applied WireGuard config: {error}"
            );
        }
    }
}

struct GatewayContext<'a> {
    shared: &'a HostShared,
    keys: &'a AppKeys,
}

/// The gateway only polls `Health`. Port policy reaches it on registration, so
/// it never needs `Info` from a CVM that can mint this token.
const GATEWAY_AGENT_SCOPES: &[&str] = &[jwt::scope::HEALTH];

/// How often the gateway's token changes. `iat` is rounded down to this, and
/// Ed25519 signatures are deterministic, so every registration within one
/// period carries the same token. With `exp` ten years after `iat`, a token
/// never lapses while registration is down.
const GATEWAY_AGENT_TOKEN_PERIOD_SECS: u64 = 365 * 24 * 3600;

const GATEWAY_AGENT_TOKEN_LIFETIME_SECS: u64 = 10 * GATEWAY_AGENT_TOKEN_PERIOD_SECS;

/// Mint the token the gateway presents to this CVM's guest agent, signed with
/// the key the agent derives the same way from the app root key.
fn gateway_agent_token(app_id: &[u8], app_root_key: &[u8]) -> Result<String> {
    let secret = ra_tls::api_v1::derive_app_key(
        app_root_key,
        jwt::INTERNAL_ISSUER_DOMAIN,
        ra_tls::api_v1::KeyAlgorithm::Ed25519,
    )?;
    let app_id = hex::encode(app_id);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let iat = now - now % GATEWAY_AGENT_TOKEN_PERIOD_SECS;
    let claims = jwt::Claims {
        iss: jwt::internal_issuer(&app_id),
        aud: app_id,
        iat,
        exp: iat + GATEWAY_AGENT_TOKEN_LIFETIME_SECS,
        scope: GATEWAY_AGENT_SCOPES.join(" "),
    };
    jwt::sign(&secret, &claims)
}

/// The app and instance ids the gateway reads from this CVM's client
/// certificate, which is what a WireGuard key proof is bound to.
fn client_cert_identity(client_cert: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(client_cert.as_bytes())
        .context("failed to parse client cert PEM")?;
    let cert = pem.parse_x509().context("failed to parse client cert")?;
    let app_info = cert
        .get_app_info()?
        .context("client cert carries no app info")?;
    Ok((app_info.app_id, app_info.instance_id))
}

/// The WireGuard key proof for the gateway node that answered `info`.
///
/// `None` when the gateway predates key proofs (no `wg_public_key`) or the
/// proof cannot be built: registering without one is exactly what older CVMs
/// do, and whether that is acceptable is the gateway's call.
fn build_wg_key_proof(
    info: Result<InfoResponse>,
    wg_sk: &str,
    identity: impl FnOnce() -> Result<(Vec<u8>, Vec<u8>)>,
) -> Option<WgKeyProof> {
    let gateway_pk = match info {
        Ok(info) if !info.wg_public_key.is_empty() => info.wg_public_key,
        Ok(_) => return None,
        Err(err) => {
            warn!("failed to get gateway info, registering without a key proof: {err:#}");
            return None;
        }
    };
    identity()
        .and_then(|(app_id, instance_id)| {
            wg_key_proof::compute(wg_sk, &gateway_pk, &app_id, &instance_id)
        })
        .inspect_err(|err| warn!("failed to build the WireGuard key proof: {err:#}"))
        .ok()
}

impl<'a> GatewayContext<'a> {
    fn new(shared: &'a HostShared, keys: &'a AppKeys) -> Self {
        Self { shared, keys }
    }

    #[errify::errify("failed to connect to gateway {gateway_url}")]
    async fn connect_gateway(
        &self,
        gateway_url: &str,
        client_key: &str,
        client_cert: &str,
        gateway_app_id: &str,
    ) -> Result<GatewayClient<HttpsConnection>> {
        let url = gateway_rpc_url(gateway_url);
        let app_ids = gateway_app_ids(gateway_app_id)?;
        // The KMS root also anchors every other app's CA, so the chain alone
        // admits any app; the app id is checked at the handshake so the agent
        // token is never sent to one.
        let tls_config = RaClientConfig::builder()
            .remote_uri(url.clone())
            .tls_client_cert(client_cert.to_string())
            .tls_client_key(client_key.to_string())
            .tls_ca_cert(self.keys.ca_cert.clone())
            .tls_skip_ca_verification(app_ids.is_none())
            .maybe_tls_server_app_ids(app_ids)
            .build()
            .tls_config()?
            .context("no server check configured")?;
        let client = HttpsClient::new(tls_config, Duration::from_secs(60));
        let connection = tokio::time::timeout(Duration::from_secs(5), client.connect(&url))
            .await
            .context("connection timed out")??;
        Ok(GatewayClient::new(connection))
    }

    async fn register_cvm(
        &self,
        gateway_url: &str,
        key_store: &GatewayKeyStore,
        gateway_app_id: &str,
    ) -> Result<RegisterCvmResponse> {
        // Not fatal: without a token the gateway's health poll is refused, which
        // costs routing but should not cost the boot.
        let agent_token =
            gateway_agent_token(&self.shared.instance_info.app_id, &self.keys.k256_key)
                .inspect_err(|err| warn!("failed to mint the guest agent token: {err:#}"))
                .ok();
        let port_policy = RpcPortPolicy {
            ports: self
                .shared
                .app_compose
                .port_policy
                .ports
                .iter()
                .map(|p| RpcPortAttrs {
                    port: p.port as u32,
                    pp: p.pp,
                })
                .collect(),
            restrict_mode: self.shared.app_compose.port_policy.restrict_mode,
        };
        let health_check = health_check_requested(&self.shared.app_compose);
        // The pre-shared key protects against a quantum computer only if it is
        // never sent over a classical key exchange.
        let wg_preshared_key = |client: &GatewayClient<HttpsConnection>| match &key_store.wg_psk {
            Some(psk) if client.client.is_post_quantum() => psk.as_bytes().to_vec(),
            _ => Vec::new(),
        };
        // Info and RegisterCvm share one connection, so behind a per-connection
        // balancer both reach the same node.
        let client = self
            .connect_gateway(
                gateway_url,
                &key_store.client_key,
                &key_store.client_cert,
                gateway_app_id,
            )
            .await?;
        let wg_key_proof = build_wg_key_proof(
            client.info().await.context("failed to get gateway info"),
            &key_store.wg_sk,
            || client_cert_identity(&key_store.client_cert),
        );
        let request = RegisterCvmRequest {
            client_public_key: key_store.wg_pk.clone(),
            port_policy: Some(port_policy),
            health_check,
            agent_token,
            wg_key_proof,
            wg_preshared_key: wg_preshared_key(&client),
        };
        let result = client
            .register_cvm(request.clone())
            .await
            .context("Failed to register CVM");
        let Err(err) = &result else {
            return result;
        };
        // If the error contains "no attestation provided", it's likely an older gateway version
        let is_legacy_gateway = format!("{err:#}").contains("no attestation provided");
        if !is_legacy_gateway {
            return result;
        }
        info!("Seems like the gateway is an older version, retrying with quote cert");
        let client = self
            .connect_gateway(
                gateway_url,
                &key_store.client_key,
                &key_store.client_cert_with_quote,
                gateway_app_id,
            )
            .await?;
        client
            .register_cvm(RegisterCvmRequest {
                wg_preshared_key: wg_preshared_key(&client),
                ..request
            })
            .await
            .context("Failed to register CVM")
    }

    async fn get_or_generate_key_store(&self) -> Result<GatewayKeyStore> {
        // Try to load existing cache
        let cache = GatewayKeyStore::load_from_default();

        // If cache is fully valid, return it
        if let Some(ref cache) = cache {
            if cache.is_cert_valid() {
                info!("Using cached gateway key store");
                return Ok(cache.clone());
            }
        }

        // Request new client certificates
        info!("Requesting new client certificates");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let cert_not_after = now + CERT_VALIDITY_SECS;
        let verifier = attestation_verifier(&self.shared.sys_config)?;
        let cert_client = CertRequestClient::create(self.keys, verifier, &self.shared.sys_config)
            .await
            .context("Failed to create cert client")?;
        let key =
            KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).context("Failed to generate key")?;

        // Request certificate without quote (for new gateways)
        let config = CertConfigV2 {
            org_name: None,
            subject: "dstack-guest-agent".to_string(),
            subject_alt_names: vec![],
            usage_server_auth: false,
            usage_client_auth: true,
            ext_quote: false,
            ext_app_info: true,
            not_before: None,
            not_after: Some(cert_not_after),
        };
        let certs = sign_cert_request(&cert_client, &key, config)
            .await
            .context("Failed to request cert")?;
        let client_cert = certs.join("\n");
        let client_key = key.serialize_pem();

        // Request certificate with quote (for pre-0.5.6 gateways)
        // TODO: Remove this once pre-0.5.6 gateways are deprecated
        let config_with_quote = CertConfigV2 {
            org_name: None,
            subject: "dstack-guest-agent".to_string(),
            subject_alt_names: vec![],
            usage_server_auth: false,
            usage_client_auth: true,
            ext_quote: true,
            ext_app_info: true,
            not_before: None,
            not_after: Some(cert_not_after),
        };
        let certs_with_quote = sign_cert_request(&cert_client, &key, config_with_quote)
            .await
            .context("Failed to request cert with quote")?;
        let client_cert_with_quote = certs_with_quote.join("\n");

        GatewayKeyStore::renewed(
            cache,
            || {
                info!("generating new WireGuard keys");
                let sk = cmd!(wg genkey)?;
                let pk =
                    cmd!(echo $sk | wg pubkey).or(Err(anyhow!("Failed to generate public key")))?;
                Ok((sk, pk))
            },
            IssuedClientCerts {
                client_cert,
                client_cert_with_quote,
                client_key,
                cert_not_after,
            },
        )
    }

    fn key_store_for_additional_cluster(
        &self,
        name: &str,
        certificate_source: &GatewayKeyStore,
    ) -> Result<(GatewayKeyStore, PathBuf)> {
        let path = PathBuf::from(format!("{GATEWAY_CACHE_PREFIX}{name}.json"));
        if let Some(cache) = GatewayKeyStore::load_from(&path) {
            if cache.is_cert_valid() {
                info!(cluster = name, "Using cached gateway cluster key store");
                return Ok((cache, path));
            }
        }
        let old = GatewayKeyStore::load_from(&path);
        let (wg_sk, wg_pk, wg_psk) = if let Some(old) = old {
            (old.wg_sk, old.wg_pk, old.wg_psk)
        } else {
            let sk = cmd!(wg genkey)?;
            let pk =
                cmd!(echo $sk | wg pubkey).or(Err(anyhow!("Failed to generate public key")))?;
            (sk, pk, None)
        };
        // Never the primary cluster's key: each cluster gets its own.
        let wg_psk = match wg_psk {
            Some(psk) => psk,
            None => generate_wg_psk()?,
        };
        let mut key_store = certificate_source.clone();
        key_store.wg_sk = wg_sk;
        key_store.wg_pk = wg_pk;
        key_store.wg_psk = Some(wg_psk);
        Ok((key_store, path))
    }

    async fn setup(&self, force: bool) -> Result<()> {
        if !self.shared.app_compose.gateway_enabled() {
            info!("dstack-gateway is not enabled");
            return Ok(());
        }
        gateway_app_ids(&self.keys.gateway_app_id)?;

        let targets = self.gateway_targets()?;
        let uses_explicit_clusters = !self.shared.sys_config.gateway_clusters.is_empty();
        info!(clusters = targets.len(), "Setting up dstack-gateway");

        // Certificates are valid for every gateway identity authorized by KMS,
        // while each cluster receives a distinct WireGuard identity.
        let primary_key_store = self.get_or_generate_key_store().await?;
        if let Err(err) = primary_key_store.save_to_default() {
            warn!("failed to save gateway cache: {err:?}");
        }

        let mut errors = Vec::new();
        for (index, target) in targets.iter().enumerate() {
            let key_store_result = if index == 0 && !uses_explicit_clusters {
                Ok((primary_key_store.clone(), PathBuf::from(GATEWAY_CACHE_PATH)))
            } else {
                self.key_store_for_additional_cluster(&target.name, &primary_key_store)
            };
            let (mut key_store, cache_path) = match key_store_result {
                Ok(value) => value,
                Err(err) => {
                    errors.push(format!("{}: {err:#}", target.name));
                    continue;
                }
            };
            carry_cluster_preference(&mut key_store, &cache_path, &target.urls);
            if let Err(err) = key_store.save_to(&cache_path) {
                warn!(cluster = %target.name, "failed to save gateway cluster cache: {err:?}");
            }

            let mut first_error = None;
            let mut response = None;
            let mut accepted_by = None;
            for url in order_by_stickiness(&target.urls, key_store.last_url.as_deref()) {
                match self
                    .register_cvm(url, &key_store, &self.keys.gateway_app_id)
                    .await
                {
                    Ok(value) => {
                        response = Some(value);
                        accepted_by = Some(url.clone());
                        break;
                    }
                    Err(err) => {
                        warn!(cluster = %target.name, %url, "Failed to register CVM: {err:?}");
                        if first_error.is_none() {
                            first_error = Some(err);
                        }
                    }
                }
            }
            record_accepting_url(&target.name, &mut key_store, &cache_path, accepted_by);
            let Some(response) = response else {
                errors.push(format!(
                    "{}: {:#}",
                    target.name,
                    first_error.unwrap_or_else(|| anyhow!("no gateway URLs configured"))
                ));
                continue;
            };
            let cluster = PreparedGatewayCluster {
                name: target.name.clone(),
                index,
                key_store,
                response,
            };
            if let Err(err) = self.apply_wireguard(cluster, force) {
                errors.push(format!("{}: {err:#}", target.name));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            bail!("failed to refresh gateway clusters: {}", errors.join("; "))
        }
    }

    fn gateway_targets(&self) -> Result<Vec<GatewayTarget>> {
        if !self.shared.sys_config.gateway_urls.is_empty()
            && !self.shared.sys_config.gateway_clusters.is_empty()
        {
            warn!("both gateway_urls and gateway_clusters are configured; ignoring gateway_urls");
        }
        let targets = if self.shared.sys_config.gateway_clusters.is_empty() {
            vec![GatewayTarget {
                name: "default".to_string(),
                urls: self.shared.sys_config.gateway_urls.clone(),
            }]
        } else {
            self.shared
                .sys_config
                .gateway_clusters
                .iter()
                .map(|cluster| GatewayTarget {
                    name: cluster.name.clone(),
                    urls: cluster.urls.clone(),
                })
                .collect()
        };
        let mut names = std::collections::HashSet::new();
        for target in &targets {
            if target.name.is_empty()
                || !target
                    .name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            {
                bail!("invalid gateway cluster name: {}", target.name);
            }
            if !names.insert(target.name.as_str()) {
                bail!("duplicate gateway cluster name: {}", target.name);
            }
            if target.urls.is_empty() {
                bail!("gateway cluster {} has no URLs", target.name);
            }
        }
        Ok(targets)
    }

    fn apply_wireguard(&self, mut cluster: PreparedGatewayCluster, force: bool) -> Result<()> {
        let interface = format!("dstack-wg{}", cluster.index);
        let config_path = format!("/etc/wireguard/{interface}.conf");
        let listen_port = 9182_u16
            .checked_add(
                cluster
                    .index
                    .try_into()
                    .context("too many gateway clusters")?,
            )
            .context("too many gateway clusters")?;
        let wg_info = cluster.response.wg.take().context("missing wg info")?;
        let new_config = render_wireguard_config(&cluster.key_store, listen_port, wg_info)?;
        let old_config = fs::read_to_string(&config_path).ok();
        if !force && old_config.as_ref() == Some(&new_config) {
            info!(cluster = %cluster.name, "WireGuard config unchanged");
            return Ok(());
        }
        let new_endpoints = wireguard_endpoint_hosts(&new_config)?;
        let applied = self.apply_wireguard_config(
            &interface,
            &config_path,
            listen_port,
            &new_config,
            &new_endpoints,
        );
        if let Err(error) = applied {
            // Registration and refresh are independent per cluster. Preserve
            // this cluster's last-known-good config if applying its replacement
            // fails; a cluster with no prior config removes the false marker so
            // the checker takes its fast missing-config retry path.
            if let Some(old_config) = old_config {
                match wireguard_endpoint_hosts(&old_config).and_then(|endpoints| {
                    self.apply_wireguard_config(
                        &interface,
                        &config_path,
                        listen_port,
                        &old_config,
                        &endpoints,
                    )
                }) {
                    Ok(()) => {
                        warn!(cluster = %cluster.name, "restored previous WireGuard config after refresh failure")
                    }
                    Err(rollback_error) => {
                        warn!(cluster = %cluster.name, "failed to restore previous WireGuard config: {rollback_error:#}");
                        remove_partial_wireguard_config(&config_path, &cluster.name);
                    }
                }
            } else {
                remove_partial_wireguard_config(&config_path, &cluster.name);
            }
            return Err(error);
        }
        Ok(())
    }

    fn apply_wireguard_config(
        &self,
        interface: &str,
        config_path: &str,
        listen_port: u16,
        config: &str,
        endpoint_hosts: &[String],
    ) -> Result<()> {
        safe_write_with_mode(config_path, config, 0o600)
            .context("failed to write WireGuard config")?;
        cmd!(ignore wg-quick down $interface)?;

        // Docker also updates iptables throughout boot. Bound every lock wait
        // so a transient xtables.lock holder neither breaks the cluster update
        // nor stalls the checker indefinitely.
        let xtables_wait = "5";
        let chain = format!("DSTACK_WG{}", interface.trim_start_matches("dstack-wg"));
        if interface == "dstack-wg0" {
            // Remove the pre-multi-cluster chain after upgrading. The new
            // per-interface chain below owns the same listen port.
            cmd!(ignore iptables -w $xtables_wait -D INPUT -p udp --dport $listen_port -j DSTACK_WG 2>/dev/null)?;
            cmd!(ignore iptables -w $xtables_wait -F DSTACK_WG 2>/dev/null)?;
            cmd!(ignore iptables -w $xtables_wait -X DSTACK_WG 2>/dev/null)?;
        }
        for iptables in ["iptables", "ip6tables"] {
            cmd!(ignore $iptables -w $xtables_wait -N $chain 2>/dev/null)?;
            cmd!($iptables -w $xtables_wait -F $chain)?;
            cmd!(ignore $iptables -w $xtables_wait -D INPUT -p udp --dport $listen_port -j $chain 2>/dev/null)?;
            cmd!($iptables -w $xtables_wait -I INPUT -p udp --dport $listen_port -j $chain)?;
        }
        for endpoint_host in endpoint_hosts {
            // One filter is enough: a name can have addresses of one family only.
            let mut admitted = false;
            for iptables in wireguard_endpoint_filters(endpoint_host) {
                admitted |=
                    cmd!($iptables -w $xtables_wait -A $chain -s $endpoint_host -j ACCEPT).is_ok();
            }
            if !admitted {
                bail!("failed to admit WireGuard endpoint host {endpoint_host}");
            }
        }
        for iptables in ["iptables", "ip6tables"] {
            cmd!($iptables -w $xtables_wait -A $chain -j DROP)?;
        }
        info!(%interface, "starting WireGuard");
        cmd!(wg-quick up $interface)?;
        Ok(())
    }
}

fn truncate(s: &[u8], len: usize) -> &[u8] {
    if s.len() > len {
        &s[..len]
    } else {
        s
    }
}

/// Return a platform-provided, per-instance value to mix into `instance_id`.
///
/// `instance_id` is normally derived from `instance_id_seed`, which is persisted
/// on the data disk. That makes it unsafe on clouds where a VM can be cloned from
/// a disk image / snapshot: every clone inherits the same seed and therefore the
/// same `instance_id`. To keep `instance_id` unique per running VM we mix in a
/// per-instance value that lives outside the cloneable disk.
///
/// On GCP we use the public key of the pre-provisioned vTPM Attestation Key. On
/// AWS EC2 we create the deterministic endorsement primary key and use its
/// public area. Both values are derived from per-instance TPM state, not from the
/// cloneable data disk, so a disk snapshot launched as a new VM gets a different
/// binding while reboot/stop-start of the same VM keeps it stable. We hash public
/// areas rather than certificates so the binding is immune to certificate
/// re-issuance.
///
/// Returns `Ok(None)` on platforms with no such binding; the `instance_id` then
/// keeps its previous seed-only derivation. Fails closed: if the platform is known
/// to provide a binding but it cannot be read, we error rather than silently fall
/// back to a duplication-prone id or to another key, and so to another id.
fn platform_instance_binding() -> Result<Option<Vec<u8>>> {
    use dstack_types::Platform;
    match Platform::detect() {
        Some(Platform::Gcp) => {
            let vtpm = tpm2::TpmContext::new(None).context("failed to open gcp vTPM")?;
            let ak = tpm::load_gcp_identity_ak(vtpm).context("failed to load gcp vTPM AK")?;
            if ak.pub_area.is_empty() {
                bail!("gcp vTPM AK public area is empty");
            }
            Ok(Some(sha256(&ak.pub_area).to_vec()))
        }
        Some(Platform::AwsEc2) => {
            let mut tpm = tpm2::TpmContext::new(None).context("failed to open NitroTPM")?;
            let template = tpm2::TpmtPublic::rsa_ek();
            let (handle, public_area) = tpm
                .create_primary(tpm2::tpm_rh::ENDORSEMENT, &template)
                .context("failed to create NitroTPM endorsement primary key")?;
            let flush_result = tpm.flush_context(handle);
            if public_area.is_empty() {
                bail!("NitroTPM endorsement public area is empty");
            }
            flush_result.context("failed to flush NitroTPM endorsement primary key")?;
            Ok(Some(sha256(&public_area).to_vec()))
        }
        _ => Ok(None),
    }
}

fn emit_key_provider_info(provider_info: &KeyProviderInfo) -> Result<()> {
    info!("Key provider info: {provider_info:?}");
    let provider_info_json = serde_json::to_vec(&provider_info)?;
    emit_runtime_event("key-provider", &provider_info_json)?;
    Ok(())
}

fn verify_manifest_version(app_compose: &AppCompose) -> Result<u32> {
    let manifest_version = app_compose
        .manifest_version_u32()
        .context("Invalid manifest_version")?;
    if manifest_version > MAX_SUPPORTED_MANIFEST_VERSION {
        bail!(
            "Unsupported manifest_version: {manifest_version}, max supported: {MAX_SUPPORTED_MANIFEST_VERSION}"
        );
    }
    Ok(manifest_version)
}

fn verify_app_compose_policy(shared: &HostShared) -> Result<()> {
    let app_compose = &shared.app_compose;
    let sys_config = &shared.sys_config;
    verify_manifest_feature_requirements(app_compose)?;
    let Some(requirements) = app_compose.requirements.as_ref() else {
        return Ok(());
    };
    if let Some(platforms) = requirements.platforms.as_deref() {
        if platforms.is_empty() {
            bail!("Unsupported attestation platform: requirements.platforms is empty");
        }
        let current_platform =
            detect_tee_variant().context("failed to detect current attestation platform")?;
        verify_platform_requirements(app_compose, current_platform)?;
    }
    if requirements.tdx_measure_acpi_tables.is_some() {
        let current_platform =
            detect_tee_variant().context("failed to detect current attestation platform")?;
        verify_tdx_measure_acpi_tables_requirement(
            app_compose,
            &sys_config.vm_config,
            current_platform,
        )?;
    }
    if let Some(launch_token_hash) = requirements.launch_token_hash.as_deref() {
        // Only touch user_config when the requirement is present; otherwise it
        // is opaque application data and must not be parsed here.
        let user_config = fs::read_to_string(shared.dir.user_config_file())
            .context("failed to read user_config for requirements.launch_token_hash")?;
        let token = launch_token_from_user_config(&user_config)?;
        verify_launch_token_requirement(launch_token_hash, &token)?;
    }
    Ok(())
}

/// The order to try a cluster's gateway URLs in, last accepting one first.
///
/// Walking the configured list every time is sticky in the wrong way. Every CVM
/// piles onto the first URL, so one node takes all registration traffic; and
/// when that node has an outage the whole fleet moves to the second URL and
/// then moves *back* the instant the first recovers. Every one of those moves
/// rewrites the instance record from a different node's memory, which is how
/// per-instance state that lives only there gets lost.
///
/// Preferring the last node that accepted turns both into one-time events: a
/// CVM that moved stays moved, and the fleet spreads over the outage rather
/// than snapping back together.
///
/// `last` is only a preference. Everything else still follows in configured
/// order, so a URL that is down costs one failed attempt and nothing more.
fn order_by_stickiness<'a>(urls: &'a [String], last: Option<&str>) -> Vec<&'a String> {
    let mut ordered = Vec::with_capacity(urls.len());
    if let Some(last) = last {
        ordered.extend(urls.iter().filter(|url| url.as_str() == last));
    }
    ordered.extend(urls.iter().filter(|url| Some(url.as_str()) != last));
    ordered
}

/// Carry the cluster's own remembered URL into a freshly resolved key store.
///
/// The preference is per cluster. The store handed in may have just been
/// rebuilt by a certificate renewal, or cloned from the primary's for an
/// additional cluster — either way the preference that counts is the one this
/// cluster's cache holds, and only while the operator still lists the URL: a
/// URL removed from the config is dropped rather than resurrected.
fn carry_cluster_preference(
    key_store: &mut GatewayKeyStore,
    cache_path: &Path,
    configured: &[String],
) {
    key_store.last_url = GatewayKeyStore::load_from(cache_path)
        .and_then(|cached| cached.last_url)
        .filter(|url| configured.iter().any(|configured| configured == url));
}

/// Persist the URL that accepted this round's registration, if it changed.
///
/// Only an acceptance updates the preference. A round where every URL failed
/// says nothing about where the instance record lives, and clearing on it
/// would have one bad tick — a full-cluster outage, or a blip in this CVM's
/// own networking — erase the fleet's spread and pile everyone back onto the
/// first configured URL at recovery.
fn record_accepting_url(
    cluster: &str,
    key_store: &mut GatewayKeyStore,
    cache_path: &Path,
    accepted_by: Option<String>,
) {
    let Some(url) = accepted_by else {
        return;
    };
    if key_store.last_url.as_deref() == Some(url.as_str()) {
        return;
    }
    if key_store.last_url.is_some() {
        info!(cluster, %url, "gateway registration moved");
    }
    key_store.last_url = Some(url);
    if let Err(err) = key_store.save_to(cache_path) {
        warn!(cluster, "failed to record the accepting gateway: {err:?}");
    }
}

/// Whether this app asked the gateway to gate its traffic on health.
///
/// Opt-in, not a build-time fact: the guest agent only refreshes a verdict when
/// the app asked for one, so telling the gateway to poll an app that did not
/// would cost every gateway node a round trip per interval to be told what it
/// already assumes.
///
/// This is the only hop between the app's manifest and the gateway's behaviour,
/// which is why it is a named function rather than an expression inside the
/// registration call: getting it wrong makes the whole feature inert fleet-wide
/// with nothing to show for it.
fn health_check_requested(app_compose: &AppCompose) -> bool {
    app_compose
        .requirements
        .as_ref()
        .is_some_and(|requirements| requirements.health_check)
}

fn verify_manifest_feature_requirements(app_compose: &AppCompose) -> Result<()> {
    let manifest_version = verify_manifest_version(app_compose)?;
    if app_compose.requirements.is_some() && manifest_version < MANIFEST_VERSION_3 {
        bail!(
            "requirements requires manifest_version >= {MANIFEST_VERSION_3}; use string manifest_version \"{MANIFEST_VERSION_3}\" so older guests fail closed"
        );
    }
    if app_compose.runner == "nerdctl-compose" && manifest_version < MANIFEST_VERSION_3 {
        bail!(
            "nerdctl-compose requires manifest_version >= {MANIFEST_VERSION_3}; use string manifest_version \"{MANIFEST_VERSION_3}\" so older guests fail closed"
        );
    }
    if app_compose.init_script.len() > 1 && manifest_version < MANIFEST_VERSION_3 {
        bail!(
            "multiple init scripts require manifest_version >= {MANIFEST_VERSION_3}; use string manifest_version \"{MANIFEST_VERSION_3}\" so older guests fail closed"
        );
    }
    if app_compose.runner != "nerdctl-compose" && app_compose.snapshotter.is_some() {
        bail!("snapshotter is only supported by the nerdctl-compose runner");
    }
    verify_health_check_requirement(app_compose)?;
    Ok(())
}

/// Reject a health-gating request this guest could not act on.
///
/// Only checks that need nothing but the manifest. The obvious third
/// check -- "does any service actually declare a `healthcheck:`?" -- is
/// deliberately *not* here, even though an app whose containers declare none
/// reports healthy forever, which is the failure this is meant to remove.
///
/// It is not here because at this point the only thing available is the raw
/// compose text, and reading it is not the same question as the one the runtime
/// answers. Scanning YAML for the key misses a `HEALTHCHECK` in the Dockerfile,
/// misses a `<<:` merge from a shared anchor (the loader does not expand merge
/// keys, so the service reads as having no `healthcheck` at all), misses
/// `extends:` and multi-file overrides -- and *passes* `healthcheck: {disable:
/// true}` and `test: ["NONE"]`, which are exactly the configurations that
/// produce no verdict at runtime. It rejects working deployments and admits
/// broken ones.
///
/// The guest agent asks the runtime instead, which is the authority, and
/// reports "nothing here can be judged" as unhealthy-with-a-reason. That
/// surfaces in the gateway log and on the dashboard rather than as a boot
/// failure, and it is right in all of the cases above.
fn verify_health_check_requirement(app_compose: &AppCompose) -> Result<()> {
    let Some(requirements) = app_compose.requirements.as_ref() else {
        return Ok(());
    };
    if !requirements.health_check {
        // A path without gating enabled is inert, not an error: an operator
        // turning gating off during an incident should not have to also delete
        // the path they will want back.
        return Ok(());
    }
    match requirements.health_status_file.as_deref() {
        Some(path) => {
            if !path.starts_with('/') {
                bail!("requirements.health_status_file must be an absolute path: {path}");
            }
        }
        None => {
            // The container fallback has nothing to look at for a runner that
            // starts no containers, so it would answer "healthy" unconditionally.
            if app_compose.runner != "docker-compose" && app_compose.runner != "nerdctl-compose" {
                bail!(
                    "requirements.health_check needs health_status_file for the {} runner; \
                     without containers to inspect there is nothing to judge",
                    app_compose.runner
                );
            }
        }
    }
    Ok(())
}

/// NTS fixes the absolute time; only a TSC the host cannot move keeps it
/// between syncs.
fn verify_secure_clock(platform: TeeVariant, sysfs: &Path) -> Result<()> {
    match platform {
        TeeVariant::DstackTdx | TeeVariant::DstackGcpTdx => {}
        TeeVariant::DstackAmdSevSnp => {
            let secure_tsc = fs::read_to_string(sysfs.join("devices/system/cpu/sev/secure_tsc"))
                .context("failed to read amd sev-snp Secure TSC status")?;
            if secure_tsc.trim() != "1" {
                bail!("secure_time requires amd sev-snp Secure TSC, which the host did not enable");
            }
        }
        TeeVariant::DstackAwsNitroTpm | TeeVariant::DstackNitroEnclave => {
            bail!("secure_time is not supported on AWS")
        }
    }
    let clocksource = fs::read_to_string(
        sysfs.join("devices/system/clocksource/clocksource0/current_clocksource"),
    )
    .context("failed to read the current clocksource")?;
    if clocksource.trim() != "tsc" {
        bail!(
            "secure_time requires the tsc clocksource, found {}",
            clocksource.trim()
        );
    }
    Ok(())
}

fn verify_platform_requirements(
    app_compose: &AppCompose,
    current_platform: TeeVariant,
) -> Result<()> {
    let Some(requirements) = app_compose.requirements.as_ref() else {
        return Ok(());
    };
    let Some(allowed_platforms) = requirements.platforms.as_deref() else {
        return Ok(());
    };
    let allowed_modes = allowed_platforms
        .iter()
        .enumerate()
        .map(|(index, platform)| parse_requirement_platform(platform, index))
        .collect::<Result<Vec<_>>>()?;
    if allowed_modes.contains(&current_platform) {
        info!(
            "platform requirement satisfied: current={}, allowed=[{}]",
            current_platform.as_str(),
            format_requirement_platforms(allowed_platforms)
        );
        return Ok(());
    }
    bail!(
        "Unsupported attestation platform: current {}, allowed [{}]",
        current_platform.as_str(),
        format_requirement_platforms(allowed_platforms)
    );
}

fn parse_requirement_platform(platform: &str, index: usize) -> Result<TeeVariant> {
    serde_json::from_value(serde_json::Value::String(platform.to_string()))
        .with_context(|| format!("Invalid requirements.platforms[{index}]: {platform}"))
}

fn format_requirement_platforms(platforms: &[String]) -> String {
    platforms.join(", ")
}

fn verify_tdx_measure_acpi_tables_requirement(
    app_compose: &AppCompose,
    vm_config: &str,
    current_platform: TeeVariant,
) -> Result<()> {
    let Some(measure_acpi_tables) = app_compose
        .requirements
        .as_ref()
        .and_then(|requirements| requirements.tdx_measure_acpi_tables)
    else {
        return Ok(());
    };
    if current_platform != TeeVariant::DstackTdx {
        return Ok(());
    }
    let vm_config: dstack_types::VmConfig = serde_json::from_str(vm_config)
        .context("failed to parse vm_config for requirements.tdx_measure_acpi_tables")?;
    let uses_lite = vm_config.tdx_attestation_variant.is_lite();
    if measure_acpi_tables && uses_lite {
        bail!(
            "unsupported TDX attestation mode: requirements.tdx_measure_acpi_tables=true requires ACPI table measurement"
        );
    }
    if !measure_acpi_tables && !uses_lite {
        bail!(
            "unsupported TDX attestation mode: requirements.tdx_measure_acpi_tables=false requires TDX lite attestation"
        );
    }
    info!(
        "tdx ACPI table measurement requirement satisfied: measure_acpi_tables={}",
        measure_acpi_tables
    );
    Ok(())
}

/// Minimum launch token length in bytes. `launch_token_hash` is public (it is
/// part of app-compose.json), so short tokens can be recovered offline via
/// brute force or precomputed tables. Length cannot prove entropy, but it
/// rejects the trivially guessable tokens; deployers should still generate
/// random tokens (e.g. 32 random alphanumeric characters).
const LAUNCH_TOKEN_MIN_LEN: usize = 32;

/// Enforce the launch-token pattern: the compose-hash-measured
/// `requirements.launch_token_hash` must match the domain-separated digest of
/// the launch token (see [`dstack_types::launch_token_hash`]). This binds a
/// deployment to a token known only to the deployer, so a host cannot launch
/// the app with substituted inputs.
fn verify_launch_token_requirement(launch_token_hash: &str, token: &str) -> Result<()> {
    let expected = hex::decode(launch_token_hash)
        .context("invalid requirements.launch_token_hash: not a hex string")?;
    if expected.len() != 32 {
        bail!(
            "invalid requirements.launch_token_hash: expected 32-byte sha256 hex, got {} bytes",
            expected.len()
        );
    }
    if token.len() < LAUNCH_TOKEN_MIN_LEN {
        bail!(
            "launch token too short: got {} bytes, minimum is {LAUNCH_TOKEN_MIN_LEN}; use a random token since launch_token_hash is public",
            token.len()
        );
    }
    if dstack_types::launch_token_hash(token)[..] != expected[..] {
        bail!("launch token mismatch: sha256(\"{}\" || launch token) does not match requirements.launch_token_hash", dstack_types::LAUNCH_TOKEN_HASH_DOMAIN);
    }
    info!("launch token requirement satisfied");
    Ok(())
}

/// Extract the launch token from `user_config` at JSON path
/// `dstack.launch_token`. Callers must only invoke this when
/// `requirements.launch_token_hash` is set; otherwise `user_config` is opaque
/// application data and must not be parsed.
fn launch_token_from_user_config(user_config: &str) -> Result<String> {
    let user_config: Value = serde_json::from_str(user_config)
        .context("failed to parse user_config as JSON for requirements.launch_token_hash")?;
    let token = user_config
        .pointer("/dstack/launch_token")
        .context("user_config is missing dstack.launch_token")?
        .as_str()
        .context("user_config dstack.launch_token is not a string")?;
    Ok(token.to_string())
}

pub async fn cmd_sys_setup(args: SetupArgs) -> Result<()> {
    let stage0 = Stage0::load(&args)?;
    set_runtime_event_version(stage0.shared.app_compose.event_log_version)
        .context("failed to configure runtime event version")?;
    let vmm = stage0.host_api();
    let result = do_sys_setup(stage0).await;
    if let Err(err) = &result {
        vmm.notify_q("boot.error", &format!("{err:#}")).await;
    }
    result
}

async fn do_sys_setup(stage0: Stage0<'_>) -> Result<()> {
    verify_app_compose_policy(&stage0.shared).context("Failed to verify app-compose policy")?;
    if stage0.shared.app_compose.secure_time {
        let platform = detect_tee_variant().context("secure_time requires a TEE platform")?;
        verify_secure_clock(platform, Path::new("/sys"))?;
        info!("Waiting for the system time to be synchronized");
        cmd! {
            chronyc waitsync 30 0.1 0 5;
        }
        .context("Failed to sync system time")?;
    } else {
        info!("System time will be synchronized by chronyd in background");
    }
    let stage1 = stage0.setup_fs().await?;
    stage1.setup().await
}

/// GPU TEE attestation gate (`requirements.gpu_policy.attest_gpu`, defaults to
/// true).
///
/// Runs before key provisioning so a CVM whose GPU cannot prove it is a
/// genuine, CC-enabled NVIDIA TEE never gets its app keys. An optional
/// application policy is measured and evaluated after `compose-hash`. The GPU
/// "ready" state is only set through NVML from here — nvidia-persistenced
/// deliberately does not set it — so CUDA work cannot be submitted to an
/// unverified GPU either.
mod gpu {
    use super::*;

    const DSTACK_GPU: &str = "/usr/bin/dstack-gpu";
    const EVENT_VERSION: u32 = 3;
    const PPCIE_EVENT_VERSION: u32 = 4;
    const PPCIE_GPUS: usize = 8;
    const PPCIE_SWITCHES: usize = 4;
    /// Signed `SWITCH_LOCK_STATUS` value of a locked NVSwitch.
    const SWITCH_LOCKED: u64 = 1;
    const POLICY_ENTRYPOINT: &str = "data.policy.nv_match";
    /// Bound Rego evaluation so a runaway application policy cannot hang boot.
    const POLICY_TIMEOUT: Duration = Duration::from_secs(10);

    use dstack_types::{GpuDeviceState, GpuState};
    use lspci::sysfs::GpuInventory;

    #[derive(Debug, Serialize)]
    struct GpuAttestationEvent {
        version: u32,
        provider: &'static str,
        devices: u32,
        cc_mode: &'static str,
        devtools: bool,
        dbgstat: NvidiaGpuDebugStatus,
        secboot: bool,
        evidence_sha256: String,
    }

    pub(super) struct GpuAttestationResult {
        /// GPU claims only: the application Rego input.
        claims: Vec<Value>,
        /// Every appraised device: the GPUs, then any NVSwitches.
        parsed_claims: Vec<NvidiaClaim>,
        output: Vec<u8>,
        devices: u32,
        ppcie: bool,
    }

    impl GpuAttestationResult {
        pub(super) fn claims(&self) -> &[Value] {
            &self.claims
        }

        pub(super) fn event(&self, devtools: bool) -> Result<Vec<u8>> {
            let dbgstat = if self
                .parsed_claims
                .iter()
                .any(|claim| claim.dbgstat == NvidiaGpuDebugStatus::Enabled)
            {
                NvidiaGpuDebugStatus::Enabled
            } else {
                NvidiaGpuDebugStatus::Disabled
            };
            let secboot = self.parsed_claims.iter().all(|claim| claim.secboot);
            attestation_event(
                &self.output,
                self.devices,
                devtools,
                dbgstat,
                secboot,
                self.ppcie,
            )
        }

        pub(super) fn verify_claim_policy(
            &self,
            state: &GpuState,
            policy: &GpuPolicy,
        ) -> Result<()> {
            verify_claim_policy(&self.parsed_claims, &state.devices, policy, state.ppcie)
        }
    }

    #[derive(Deserialize)]
    struct NvattestOutput {
        result_code: i64,
        claims: Vec<Value>,
    }

    /// One appraised GPU or NVSwitch. Every field is derived by nvattest from
    /// the device-signed report; the host-reported NVML/NSCQ state is not.
    #[derive(Debug, Deserialize)]
    struct NvidiaClaim {
        #[serde(rename = "x-nvidia-device-type")]
        device_type: String,
        eat_nonce: String,
        #[serde(
            rename = "x-nvidia-gpu-attestation-report-nonce-match",
            alias = "x-nvidia-switch-attestation-report-nonce-match"
        )]
        nonce_match: bool,
        measres: String,
        secboot: bool,
        dbgstat: NvidiaGpuDebugStatus,
        #[serde(default)]
        ueid: String,
        /// GPU mode from the signed `FEATURE_FLAG`; absent on old firmware.
        #[serde(rename = "x-nvidia-gpu-mode")]
        mode: Option<String>,
        #[serde(rename = "x-nvidia-switch-pdi")]
        pdi: Option<String>,
        /// The PDIs of the devices on the other side of the fabric.
        #[serde(
            default,
            rename = "x-nvidia-gpu-switch-pdis",
            alias = "x-nvidia-switch-gpu-pdis"
        )]
        peer_pdis: Vec<String>,
        #[serde(rename = "x-dstack-switch-lock-status")]
        lock_status: Option<u64>,
    }

    impl NvidiaClaim {
        fn verify(&self, policy: &GpuPolicy, ppcie: bool) -> Result<()> {
            ensure!(self.measres == "success", "unsuccessful measurements");
            ensure!(
                policy.allow_insecure_boot || self.secboot,
                "secure boot is not asserted"
            );
            ensure!(
                policy.allow_debug || self.dbgstat == NvidiaGpuDebugStatus::Disabled,
                "debug mode is not disabled"
            );
            if self.device_type == "gpu" {
                // CC modes are single- and multi-GPU passthrough. Firmware
                // without the feature flag predates PPCIe and is CC-only.
                let mode = self.mode.as_deref();
                let expected = if ppcie {
                    mode == Some("ppcie")
                } else {
                    matches!(mode, None | Some("spt" | "mpt"))
                };
                ensure!(expected, "unexpected signed GPU mode {mode:?}");
            }
            Ok(())
        }
    }

    #[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(rename_all = "lowercase")]
    enum NvidiaGpuDebugStatus {
        Disabled,
        Enabled,
    }

    struct ValidatedClaims {
        raw: Vec<Value>,
        parsed: Vec<NvidiaClaim>,
    }

    /// Count passed-through display-class GPUs through sysfs so devices which
    /// the NVIDIA driver did not bind cannot be hidden from the gate. Reading
    /// the inventory is fail-closed: a mixed NVIDIA/non-NVIDIA set must not be
    /// represented by an attestation result for only the NVIDIA subset.
    ///
    /// The scan itself lives in `lspci::sysfs` because the guest agent's GPU
    /// telemetry gate needs the same answer with a different failure policy.
    pub(super) fn gpu_inventory() -> Result<GpuInventory> {
        lspci::sysfs::gpu_inventory()
    }

    pub(super) fn nvidia_gpu_count(inventory: GpuInventory) -> Result<u32> {
        if inventory.total != inventory.nvidia {
            bail!(
                "unsupported non-NVIDIA GPU attached: found {} display GPUs, {} NVIDIA",
                inventory.total,
                inventory.nvidia
            );
        }
        Ok(inventory.nvidia)
    }

    /// `dstack-util` is linked statically and cannot load NVML, so every NVML
    /// call goes through the `dstack-gpu` helper.
    async fn run_dstack_gpu(subcommand: &str, expected_devices: u32) -> Result<Vec<u8>> {
        let expected_devices = expected_devices.to_string();
        let args = [subcommand, "--expected-devices", &expected_devices];
        let output = nvattest::run_command(DSTACK_GPU, &args, nvattest::DEFAULT_TIMEOUT).await?;
        if !output.status.success() {
            bail!(
                "dstack-gpu {subcommand} exited with {}: {}",
                output.status,
                nvattest::truncated_lossy(&output.stderr, 512)
            );
        }
        Ok(output.stdout)
    }

    /// Read the PPCIe mode and the CC and DevTools state of every expected GPU.
    pub(super) async fn query_gpu_state(expected_devices: u32) -> Result<GpuState> {
        let stdout = run_dstack_gpu("state", expected_devices).await?;
        serde_json::from_slice(&stdout).context("failed to parse dstack-gpu state output")
    }

    /// Set the system-wide GPU ready state.
    pub(super) async fn set_gpu_ready_state(expected_devices: u32) -> Result<()> {
        run_dstack_gpu("set-ready", expected_devices).await?;
        info!("GPU ready state set");
        Ok(())
    }

    fn validate_attestation_output(
        stdout: &[u8],
        nonce: &str,
        device_type: &str,
        expected_devices: usize,
    ) -> Result<ValidatedClaims> {
        let output: NvattestOutput =
            serde_json::from_slice(stdout).context("failed to parse nvattest JSON output")?;
        if output.result_code != 0 {
            bail!(
                "nvattest JSON result is not successful (result_code={})",
                output.result_code
            );
        }
        if output.claims.len() != expected_devices {
            bail!(
                "{device_type} attestation count mismatch: expected {expected_devices}, got {}",
                output.claims.len()
            );
        }
        let mut parsed_claims = Vec::with_capacity(output.claims.len());
        for (index, claim) in output.claims.iter().enumerate() {
            let claim: NvidiaClaim = serde_json::from_value(claim.clone())
                .with_context(|| format!("invalid {device_type} claim at index {index}"))?;
            if claim.device_type != device_type {
                bail!("{device_type} claim at index {index} has an invalid device type");
            }
            if claim.eat_nonce != nonce || !claim.nonce_match {
                bail!("{device_type} claim at index {index} has an invalid nonce");
            }
            parsed_claims.push(claim);
        }
        Ok(ValidatedClaims {
            raw: output.claims,
            parsed: parsed_claims,
        })
    }

    fn verify_claim_policy(
        claims: &[NvidiaClaim],
        devices: &[GpuDeviceState],
        policy: &GpuPolicy,
        ppcie: bool,
    ) -> Result<()> {
        let gpus = claims
            .iter()
            .filter(|claim| claim.device_type == "gpu")
            .count();
        if devices.len() != gpus {
            bail!(
                "gpu state count mismatch: expected {gpus}, got {}",
                devices.len()
            );
        }
        for (index, device) in devices.iter().enumerate() {
            if !ppcie && !device.cc_enabled {
                bail!("gpu at index {index} does not enable confidential compute mode");
            }
            if device.devtools && !policy.allow_devtools {
                bail!("gpu at index {index} enables NVIDIA DevTools mode");
            }
        }
        for (index, claim) in claims.iter().enumerate() {
            claim.verify(policy, ppcie).with_context(|| {
                format!("{} claim at index {index} rejected", claim.device_type)
            })?;
        }
        Ok(())
    }

    fn attestation_event(
        stdout: &[u8],
        devices: u32,
        devtools: bool,
        dbgstat: NvidiaGpuDebugStatus,
        secboot: bool,
        ppcie: bool,
    ) -> Result<Vec<u8>> {
        let event = GpuAttestationEvent {
            version: if ppcie {
                PPCIE_EVENT_VERSION
            } else {
                EVENT_VERSION
            },
            provider: "nvidia",
            devices,
            cc_mode: if ppcie { "ppcie" } else { "on" },
            devtools,
            dbgstat,
            secboot,
            evidence_sha256: hex::encode(sha256(stdout)),
        };
        serde_json::to_vec(&event).context("failed to serialize GPU attestation event")
    }

    /// Check the PPCIe fabric from signed claims: every NVSwitch is locked,
    /// and the GPUs and NVSwitches each report exactly the other set.
    fn verify_fabric(gpus: &[NvidiaClaim], switches: &[NvidiaClaim]) -> Result<()> {
        let mut switch_pdis = BTreeSet::new();
        for switch in switches {
            ensure!(
                switch.lock_status == Some(SWITCH_LOCKED),
                "NVSwitch is not locked (signed lock status {:?})",
                switch.lock_status
            );
            let pdi = switch
                .pdi
                .as_deref()
                .and_then(normalize_pdi)
                .context("NVSwitch has no PDI")?;
            ensure!(switch_pdis.insert(pdi), "duplicate NVSwitch PDI");
        }
        let gpu_pdis = switches
            .first()
            .map(|switch| topology_pdis(&switch.peer_pdis))
            .unwrap_or_default();
        ensure!(
            gpu_pdis.len() == PPCIE_GPUS
                && switches
                    .iter()
                    .all(|switch| topology_pdis(&switch.peer_pdis) == gpu_pdis),
            "NVSwitches do not report the same full GPU set"
        );
        let mut ueids = BTreeSet::new();
        for gpu in gpus {
            ensure!(
                !gpu.ueid.is_empty() && ueids.insert(&gpu.ueid),
                "missing or duplicate GPU identity"
            );
            ensure!(
                topology_pdis(&gpu.peer_pdis) == switch_pdis,
                "GPU does not report the attested NVSwitch set"
            );
        }
        Ok(())
    }

    /// An all-zero PDI marks an unpopulated topology slot.
    fn normalize_pdi(pdi: &str) -> Option<String> {
        pdi.bytes()
            .any(|b| b != b'0')
            .then(|| pdi.to_ascii_uppercase())
    }

    fn topology_pdis(pdis: &[String]) -> BTreeSet<String> {
        pdis.iter().filter_map(|pdi| normalize_pdi(pdi)).collect()
    }

    /// Run local GPU attestation via nvattest with a fresh evidence nonce. If
    /// sys-config selects a collateral proxy, both RIM and OCSP traffic is
    /// routed through it and NVIDIA's Trust Outpost policy accepts cached OCSP
    /// responses whose responder nonce no longer matches. The independent GPU
    /// evidence nonce remains mandatory and is checked below.
    pub(super) async fn attest_gpu(
        expected_devices: u32,
        ppcie: bool,
        proxy_url: Option<&str>,
    ) -> Result<GpuAttestationResult> {
        if !nvattest::available() {
            bail!("nvattest is not available in this image");
        }
        if ppcie && expected_devices as usize != PPCIE_GPUS {
            bail!("PPCIe requires {PPCIE_GPUS} GPUs, found {expected_devices}");
        }
        // Certificate/OCSP validation needs a sane clock even when
        // secure_time is off; give chrony up to 30s to sync before attesting.
        if let Err(err) = cmd!(chronyc waitsync 30 0 0 1) {
            warn!("system clock not synchronized: {err:?}");
        }
        let nonce: [u8; nvattest::NONCE_LEN] = rand::thread_rng().gen();
        let run = |device| nvattest::run(device, &nonce, proxy_url, nvattest::DEFAULT_TIMEOUT);
        let (nonce_hex, output) = run("gpu").await?;
        // Persist before judging the exit status: a failed appraisal is exactly
        // when the evidence is worth having on disk.
        save_attestation_output(GPU_ATTESTATION_OUTPUT, &output.stdout)
            .context("failed to save GPU attestation output")?;
        nvattest::check_status(&output)?;
        let gpus = validate_attestation_output(
            &output.stdout,
            &nonce_hex,
            "gpu",
            expected_devices as usize,
        )?;
        let mut result = GpuAttestationResult {
            claims: gpus.raw,
            parsed_claims: gpus.parsed,
            output: output.stdout,
            devices: expected_devices,
            ppcie,
        };
        if !ppcie {
            return Ok(result);
        }
        let (_, switches) = run("nvswitch").await?;
        result.output = serde_json::to_vec(&serde_json::json!({
            "gpu_output": hex::encode(&result.output),
            "nvswitch_output": hex::encode(&switches.stdout),
        }))?;
        save_attestation_output(PPCIE_ATTESTATION_OUTPUT, &result.output)
            .context("failed to save PPCIe attestation output")?;
        nvattest::check_status(&switches)?;
        let switches =
            validate_attestation_output(&switches.stdout, &nonce_hex, "nvswitch", PPCIE_SWITCHES)?;
        verify_fabric(&result.parsed_claims, &switches.parsed)?;
        result.parsed_claims.extend(switches.parsed);
        Ok(result)
    }

    pub(super) fn measure_gpu_policy(compose_path: &Path) -> Result<[u8; 32]> {
        let compose_json = fs::read(compose_path)
            .with_context(|| format!("failed to read {}", compose_path.display()))?;
        let digest = gpu_policy_hash(&compose_json).context("failed to hash raw GPU policy")?;
        emit_runtime_event("gpu-policy-hash", &digest)
            .context("failed to emit GPU policy measurement")?;
        Ok(digest)
    }

    pub(super) fn evaluate_rego_policy(policy: &GpuPolicy, claims: &[Value]) -> Result<()> {
        let Some(rego) = policy.rego.as_deref() else {
            return Ok(());
        };
        evaluate_policy(rego, claims).context("failed to apply GPU Rego policy")
    }

    /// Evaluate the app-provided Rego v0 policy using the same input shape as
    /// NVIDIA relying-party policies: the nvattest `claims` JSON array.
    pub(super) fn evaluate_policy(policy: &str, claims: &[Value]) -> Result<()> {
        evaluate_policy_with_timeout(policy, claims, POLICY_TIMEOUT)
    }

    fn evaluate_policy_with_timeout(
        policy: &str,
        claims: &[Value],
        timeout: Duration,
    ) -> Result<()> {
        let mut engine = regorus::Engine::new();
        engine.set_rego_v0(true);
        engine.set_execution_timer_config(regorus::utils::limits::ExecutionTimerConfig {
            limit: timeout,
            check_interval: std::num::NonZeroU32::new(1024).unwrap_or(std::num::NonZeroU32::MIN),
        });
        engine
            .add_policy("gpu-policy.rego".to_string(), policy.to_string())
            .context("failed to load GPU policy")?;
        let input = serde_json::to_string(claims).context("failed to serialize GPU claims")?;
        engine
            .set_input_json(&input)
            .context("failed to set GPU policy input")?;
        if !engine
            .eval_bool_query(POLICY_ENTRYPOINT.to_string(), false)
            .context("failed to evaluate GPU policy")?
        {
            bail!("gpu policy rejected the attestation claims");
        }
        Ok(())
    }

    fn save_attestation_output(path: &str, output: &[u8]) -> Result<()> {
        let output_path = Path::new(path);
        if let Some(parent) = output_path.parent() {
            fs::create_dir_all(parent)?;
        }
        safe_write(output_path, output)?;
        fs::set_permissions(
            output_path,
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )?;
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn nvattest_output(nonce: &str, claims: usize) -> Vec<u8> {
            let claims = (0..claims)
                .map(|_| {
                    serde_json::json!({
                        "x-nvidia-device-type": "gpu",
                        "eat_nonce": nonce,
                        "x-nvidia-gpu-attestation-report-nonce-match": true,
                        "measres": "success",
                        "secboot": true,
                        "dbgstat": "disabled"
                    })
                })
                .collect::<Vec<_>>();
            serde_json::to_vec(&serde_json::json!({
                "result_code": 0,
                "claims": claims,
                "detached_eat": {}
            }))
            .unwrap()
        }

        // Captured with the pinned nvattest SDK on an Ubuntu 22.04 GCP A3 TDX
        // VM with an H100 and the NVIDIA 580 open kernel driver.
        const H100_ATTESTATION_OUTPUT: &[u8] =
            include_bytes!("../tests/fixtures/gpu_attestation_h100.json");

        /// The `AttestGpu` API documents that its output cannot be verified by a
        /// third party, because the local verifier reports a conclusion rather
        /// than the GPU's signed report. That is a claim about NVIDIA's output
        /// format, so pin it: if a future SDK starts signing the detached EAT,
        /// this fails and the API docs need revisiting rather than quietly
        /// becoming wrong.
        #[test]
        fn local_verifier_output_is_unsigned_self_report() {
            let output: Value = serde_json::from_slice(H100_ATTESTATION_OUTPUT).unwrap();
            let eat = &output["detached_eat"];
            let jwt = eat[0][1].as_str().expect("detached EAT carries a JWT");
            let (header_b64, rest) = jwt.split_once('.').unwrap();
            let (_, signature) = rest.split_once('.').unwrap();
            assert!(
                signature.is_empty(),
                "detached EAT is signed; AttestGpu docs claim it is not"
            );

            use base64::Engine as _;
            let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(header_b64)
                .unwrap();
            let header: Value = serde_json::from_slice(&header).unwrap();
            assert_eq!(header["alg"], "none");

            // And the signed artifacts really are absent: the claims carry
            // verdicts about the certificate chain, not the chain itself.
            let claim = &output["claims"][0];
            assert_eq!(
                claim["x-nvidia-gpu-attestation-report-signature-verified"],
                true
            );
            assert!(
                claim["x-nvidia-gpu-attestation-report-cert-chain"]
                    .as_object()
                    .expect("cert-chain claim is a verdict object")
                    .keys()
                    .all(|key| key.starts_with("x-nvidia-cert-")),
                "cert-chain claim carries certificates, not just verdicts"
            );
        }

        #[test]
        fn gpu_count_rejects_non_nvidia_gpus() {
            let mixed = GpuInventory {
                total: 2,
                nvidia: 1,
            };
            assert!(nvidia_gpu_count(mixed).is_err());

            let nvidia = GpuInventory {
                total: 2,
                nvidia: 2,
            };
            assert_eq!(nvidia_gpu_count(nvidia).unwrap(), 2);
        }

        #[test]
        fn basic_policy_requires_cc_and_rejects_devtools_by_default() {
            let nonce = "44".repeat(32);
            let output = nvattest_output(&nonce, 1);
            let claims = validate_attestation_output(&output, &nonce, "gpu", 1).unwrap();
            let production = [GpuDeviceState {
                cc_enabled: true,
                devtools: false,
            }];
            verify_claim_policy(&claims.parsed, &production, &GpuPolicy::default(), false).unwrap();
            assert!(
                verify_claim_policy(&claims.parsed, &[], &GpuPolicy::default(), false).is_err()
            );

            let non_cc = [GpuDeviceState {
                cc_enabled: false,
                devtools: false,
            }];
            let err = verify_claim_policy(&claims.parsed, &non_cc, &GpuPolicy::default(), false)
                .unwrap_err();
            assert!(err.to_string().contains("confidential compute mode"));

            let devtools = [GpuDeviceState {
                cc_enabled: true,
                devtools: true,
            }];
            assert!(
                verify_claim_policy(&claims.parsed, &devtools, &GpuPolicy::default(), false)
                    .is_err()
            );
            verify_claim_policy(
                &claims.parsed,
                &devtools,
                &GpuPolicy {
                    allow_devtools: true,
                    ..Default::default()
                },
                false,
            )
            .unwrap();
        }

        #[test]
        fn ppcie_requires_signed_mode_locked_switches_and_matching_topology() {
            use serde_json::json;

            let nonce = "55".repeat(32);
            let switch_pdis = (1..=4).map(|id| format!("{id:016X}")).collect::<Vec<_>>();
            let gpu_pdis = (1..=8).map(|id| format!("{id:016X}")).collect::<Vec<_>>();
            let mut gpus: Value = serde_json::from_slice(&nvattest_output(&nonce, 8)).unwrap();
            for (id, gpu) in gpus["claims"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .enumerate()
            {
                gpu["ueid"] = json!(id.to_string());
                gpu["x-nvidia-gpu-mode"] = json!("ppcie");
                gpu["x-nvidia-gpu-switch-pdis"] = json!(switch_pdis);
            }
            let switch_claims = switch_pdis
                .iter()
                .map(|pdi| {
                    json!({
                        "x-nvidia-device-type": "nvswitch",
                        "eat_nonce": nonce,
                        "x-nvidia-switch-attestation-report-nonce-match": true,
                        "measres": "success",
                        "secboot": true,
                        "dbgstat": "disabled",
                        "x-dstack-switch-lock-status": 1,
                        "x-nvidia-switch-pdi": pdi,
                        "x-nvidia-switch-gpu-pdis": gpu_pdis,
                    })
                })
                .collect::<Vec<_>>();
            let switches = json!({"result_code": 0, "claims": switch_claims});
            let cc_off = [GpuDeviceState {
                cc_enabled: false,
                devtools: false,
            }; PPCIE_GPUS];
            let appraise = |gpus: &Value, switches: &Value| -> Result<()> {
                let gpus =
                    validate_attestation_output(&serde_json::to_vec(gpus)?, &nonce, "gpu", 8)?;
                let switches = validate_attestation_output(
                    &serde_json::to_vec(switches)?,
                    &nonce,
                    "nvswitch",
                    PPCIE_SWITCHES,
                )?;
                verify_fabric(&gpus.parsed, &switches.parsed)?;
                let claims = gpus
                    .parsed
                    .into_iter()
                    .chain(switches.parsed)
                    .collect::<Vec<_>>();
                verify_claim_policy(&claims, &cc_off, &GpuPolicy::default(), true)
            };
            appraise(&gpus, &switches).unwrap();

            for (key, value) in [
                ("x-dstack-switch-lock-status", json!(0)),
                ("x-dstack-switch-lock-status", Value::Null),
                ("eat_nonce", json!("stale")),
                ("measres", json!("fail")),
                ("x-nvidia-switch-pdi", json!(switch_pdis[1])),
                ("x-nvidia-switch-gpu-pdis", json!(gpu_pdis[1..])),
            ] {
                let mut invalid = switches.clone();
                invalid["claims"][0][key] = value;
                assert!(
                    appraise(&gpus, &invalid).is_err(),
                    "accepted NVSwitch {key}"
                );
            }
            for (key, value) in [
                ("x-nvidia-gpu-mode", json!("spt")),
                ("x-nvidia-gpu-mode", Value::Null),
                ("ueid", json!("1")),
                ("x-nvidia-gpu-switch-pdis", json!(switch_pdis[1..])),
            ] {
                let mut invalid = gpus.clone();
                invalid["claims"][0][key] = value;
                assert!(appraise(&invalid, &switches).is_err(), "accepted GPU {key}");
            }
            let mut missing_switch = switches.clone();
            missing_switch["claims"].as_array_mut().unwrap().pop();
            assert!(appraise(&gpus, &missing_switch).is_err());
        }

        #[test]
        fn cc_launch_rejects_a_gpu_signing_another_mode() {
            let nonce = "66".repeat(32);
            let devices = [GpuDeviceState {
                cc_enabled: true,
                devtools: false,
            }];
            for (mode, accepted) in [
                (Value::Null, true),
                (serde_json::json!("spt"), true),
                (serde_json::json!("mpt"), true),
                (serde_json::json!("ppcie"), false),
                (serde_json::json!("invalid"), false),
            ] {
                let mut output: Value =
                    serde_json::from_slice(&nvattest_output(&nonce, 1)).unwrap();
                output["claims"][0]["x-nvidia-gpu-mode"] = mode;
                let output = serde_json::to_vec(&output).unwrap();
                let claims = validate_attestation_output(&output, &nonce, "gpu", 1).unwrap();
                let result =
                    verify_claim_policy(&claims.parsed, &devices, &GpuPolicy::default(), false);
                assert_eq!(result.is_ok(), accepted);
            }
        }

        #[test]
        fn nvattest_output_requires_every_expected_gpu_and_fresh_nonce() {
            let nonce = "11".repeat(32);
            let valid = nvattest_output(&nonce, 2);
            validate_attestation_output(&valid, &nonce, "gpu", 2).unwrap();
            assert!(validate_attestation_output(&valid, &nonce, "gpu", 1).is_err());

            let mut invalid: Value = serde_json::from_slice(&valid).unwrap();
            invalid["claims"][1]["eat_nonce"] = Value::String("stale".to_string());
            assert!(validate_attestation_output(
                &serde_json::to_vec(&invalid).unwrap(),
                &nonce,
                "gpu",
                2
            )
            .is_err());

            // Basic claim settings are enforced after structural validation.
            let mut extra_claims: Value = serde_json::from_slice(&valid).unwrap();
            extra_claims["claims"][0]["dbgstat"] = Value::String("enabled".to_string());
            validate_attestation_output(
                &serde_json::to_vec(&extra_claims).unwrap(),
                &nonce,
                "gpu",
                2,
            )
            .unwrap();
        }

        #[test]
        fn basic_claim_policy_is_fail_closed_and_honors_opt_ins() {
            let nonce = "33".repeat(32);
            let output = nvattest_output(&nonce, 1);
            let claims = validate_attestation_output(&output, &nonce, "gpu", 1).unwrap();
            let devices = [GpuDeviceState {
                cc_enabled: true,
                devtools: false,
            }];
            verify_claim_policy(&claims.parsed, &devices, &GpuPolicy::default(), false).unwrap();

            let with_policy = |name: &str, value: Value, policy: &GpuPolicy| {
                let mut output: Value = serde_json::from_slice(&output).unwrap();
                output["claims"][0][name] = value;
                let output = serde_json::to_vec(&output).unwrap();
                let claims = validate_attestation_output(&output, &nonce, "gpu", 1).unwrap();
                verify_claim_policy(&claims.parsed, &devices, policy, false)
            };

            assert!(with_policy("secboot", Value::Bool(false), &GpuPolicy::default()).is_err());
            with_policy(
                "secboot",
                Value::Bool(false),
                &GpuPolicy {
                    allow_insecure_boot: true,
                    ..Default::default()
                },
            )
            .unwrap();

            assert!(with_policy(
                "dbgstat",
                Value::String("enabled".to_string()),
                &GpuPolicy::default(),
            )
            .is_err());
            with_policy(
                "dbgstat",
                Value::String("enabled".to_string()),
                &GpuPolicy {
                    allow_debug: true,
                    ..Default::default()
                },
            )
            .unwrap();

            let mut unknown_debug: Value = serde_json::from_slice(&output).unwrap();
            unknown_debug["claims"][0]["dbgstat"] = Value::String("unknown".to_string());
            assert!(validate_attestation_output(
                &serde_json::to_vec(&unknown_debug).unwrap(),
                &nonce,
                "gpu",
                1
            )
            .is_err());

            assert!(with_policy(
                "measres",
                Value::String("failure".to_string()),
                &GpuPolicy {
                    allow_debug: true,
                    allow_insecure_boot: true,
                    ..Default::default()
                },
            )
            .is_err());

            for required in ["measres", "secboot", "dbgstat"] {
                let mut missing: Value = serde_json::from_slice(&output).unwrap();
                missing["claims"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove(required);
                assert!(validate_attestation_output(
                    &serde_json::to_vec(&missing).unwrap(),
                    &nonce,
                    "gpu",
                    1
                )
                .is_err());
            }
        }

        #[test]
        fn real_h100_attestation_fixture_validates_and_drives_rego() {
            let nonce = "11".repeat(32);
            let claims =
                validate_attestation_output(H100_ATTESTATION_OUTPUT, &nonce, "gpu", 1).unwrap();
            assert_eq!(claims.raw[0]["hwmodel"], "GH100 A01 GSP BROM");
            assert_eq!(claims.raw[0]["x-nvidia-gpu-claims-version"], "3.0");
            verify_claim_policy(
                &claims.parsed,
                &[GpuDeviceState {
                    cc_enabled: true,
                    devtools: false,
                }],
                &GpuPolicy::default(),
                false,
            )
            .unwrap();

            let policy = r#"
                package policy
                default nv_match = false
                nv_match {
                    count(input) == 1
                    input[0].secboot == true
                    input[0].dbgstat == "disabled"
                    input[0].measres == "success"
                }
            "#;
            evaluate_policy(policy, &claims.raw).unwrap();
        }

        #[test]
        fn event_commits_to_complete_nvattest_output() {
            let nonce = "22".repeat(32);
            let output = nvattest_output(&nonce, 1);
            let event: Value = serde_json::from_slice(
                &attestation_event(
                    &output,
                    1,
                    true,
                    NvidiaGpuDebugStatus::Enabled,
                    false,
                    false,
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(event["version"], EVENT_VERSION);
            assert_eq!(event["devices"], 1);
            assert!(event.get("policy").is_none());
            assert_eq!(event["cc_mode"], "on");
            assert_eq!(event["devtools"], true);
            assert_eq!(event["dbgstat"], "enabled");
            assert_eq!(event["secboot"], false);
            assert_eq!(event["evidence_sha256"], hex::encode(sha256(&output)));
        }

        #[test]
        fn app_policy_receives_claims_array_and_must_return_true() {
            let claims = vec![serde_json::json!({"status": "accepted"})];
            let policy = r#"
                package policy
                default nv_match = false
                nv_match {
                    count(input) == 1
                    input[0].status == "accepted"
                }
            "#;
            evaluate_policy(policy, &claims).unwrap();
            assert!(evaluate_policy(policy, &[]).is_err());

            let rejected = vec![serde_json::json!({"status": "rejected"})];
            assert!(evaluate_policy(policy, &rejected).is_err());
            assert!(evaluate_policy("package policy", &claims).is_err());
            assert!(evaluate_policy("not valid rego", &claims).is_err());

            let allow_no_gpus = GpuPolicy {
                rego: Some(
                    r#"
                        package policy
                        default nv_match = false
                        nv_match { count(input) == 0 }
                    "#
                    .to_string(),
                ),
                ..Default::default()
            };
            evaluate_rego_policy(&allow_no_gpus, &[]).unwrap();

            let require_one_gpu = GpuPolicy {
                rego: Some(policy.to_string()),
                ..Default::default()
            };
            assert!(evaluate_rego_policy(&require_one_gpu, &[]).is_err());
            evaluate_rego_policy(&GpuPolicy::default(), &[]).unwrap();
        }

        #[test]
        fn rego_policy_evaluation_is_time_bounded() {
            let policy = r#"
                package policy
                default nv_match = false
                nv_match {
                    count([x |
                        x := numbers.range(0, 5000)[_]
                        y := numbers.range(0, 5000)[_]
                        x == y
                    ]) > 0
                }
            "#;
            evaluate_policy_with_timeout(policy, &[], Duration::from_millis(50)).unwrap_err();
        }

        #[test]
        fn gpu_policy_measurement_defaults_to_empty_object_and_uses_raw_json() {
            let no_requirements = br#"{}"#;
            let absent = br#"{"requirements": {}}"#;
            let empty_digest = sha256(b"{}");
            assert_eq!(gpu_policy_hash(no_requirements).unwrap(), empty_digest);
            assert_eq!(gpu_policy_hash(absent).unwrap(), empty_digest);

            let empty = br#"{"requirements": {"gpu_policy": {}}}"#;
            assert_eq!(gpu_policy_hash(empty).unwrap(), empty_digest);

            let explicit_default = br#"{"requirements":{"gpu_policy":{"attest_gpu":true}}}"#;
            let explicit_default_digest = gpu_policy_hash(explicit_default).unwrap();
            assert_ne!(explicit_default_digest, empty_digest);

            let reordered = br#"
                {
                    "requirements": {
                        "gpu_policy": {
                            "rego": "package policy",
                            "allow_debug": false
                        }
                    }
                }
            "#;
            let canonical_order =
                br#"{"requirements":{"gpu_policy":{"allow_debug":false,"rego":"package policy"}}}"#;
            assert_eq!(
                gpu_policy_hash(reordered).unwrap(),
                gpu_policy_hash(canonical_order).unwrap()
            );
        }
    }
}

impl Stage0<'_> {
    /// Enforce `requirements.gpu_policy.attest_gpu` (default true): attest an
    /// attached NVIDIA GPU before continuing to key provisioning, or — when
    /// explicitly disabled — set the GPU ready state without verification. The
    /// optional Rego policy is always evaluated; when no attestation is
    /// performed, its claims-array input is empty.
    ///
    /// Returns the policy digest and, when a GPU was attested, the
    /// `gpu-attestation` event payload. The caller measures that payload only
    /// after key provisioning: see [`Stage0::setup_fs`].
    async fn measure_gpu(&self) -> Result<([u8; 32], Option<Vec<u8>>)> {
        let gpu_policy_hash = gpu::measure_gpu_policy(&self.shared.dir.app_compose_file())?;

        let gpu_policy = self
            .shared
            .app_compose
            .requirements
            .as_ref()
            .map(|requirements| requirements.gpu_policy.clone())
            .unwrap_or_default();

        let inventory = gpu::gpu_inventory()?;
        if !gpu_policy.attest_gpu {
            // Attestation is explicitly disabled, so there are no claims. Rego
            // still runs with an empty input before any GPU is made ready.
            gpu::evaluate_rego_policy(&gpu_policy, &[])?;
            if gpu_policy.rego.is_some() {
                info!("application GPU Rego policy accepted an empty claims array");
            }
            if inventory.nvidia == 0 {
                return Ok((gpu_policy_hash, None));
            }
            warn!(
                "requirements.gpu_policy.attest_gpu is false; setting GPU ready state without attestation"
            );
            // Best-effort: a GPU with CC mode off has no ready state to set.
            if let Err(err) = gpu::set_gpu_ready_state(inventory.nvidia).await {
                warn!("failed to set GPU ready state: {err:?}");
            }
            return Ok((gpu_policy_hash, None));
        }
        let expected_devices = gpu::nvidia_gpu_count(inventory)?;
        if expected_devices == 0 {
            gpu::evaluate_rego_policy(&gpu_policy, &[])?;
            if gpu_policy.rego.is_some() {
                info!("application GPU Rego policy accepted an empty claims array");
            }
            return Ok((gpu_policy_hash, None));
        }
        self.vmm.notify_q("boot.progress", "attesting GPU").await;
        info!("verifying GPU TEE attestation");
        let gpu_state = gpu::query_gpu_state(expected_devices).await?;
        let attestation = gpu::attest_gpu(
            expected_devices,
            gpu_state.ppcie,
            self.shared
                .sys_config
                .nvidia_attestation_proxy_url
                .as_deref(),
        )
        .await?;

        attestation
            .verify_claim_policy(&gpu_state, &gpu_policy)
            .context("failed to apply basic GPU policy")?;
        gpu::evaluate_rego_policy(&gpu_policy, attestation.claims())?;

        info!("application GPU policy accepted the attestation claims and state");
        gpu::set_gpu_ready_state(expected_devices).await?;
        let devtools = gpu_state.devices.iter().any(|device| device.devtools);
        let event = attestation.event(devtools)?;
        info!("GPU TEE attestation succeeded");
        Ok((gpu_policy_hash, Some(event)))
    }
}

/// Owns the inputs needed to (re)register this CVM with dstack-gateway.
///
/// Loading is separated from refreshing so a long-running caller (the gateway
/// checker) can pay the parsing cost once and then refresh repeatedly.
pub struct GatewayRefresher {
    shared: HostShared,
    keys: AppKeys,
}

impl GatewayRefresher {
    /// Load the host-shared config and app keys from `work_dir`.
    pub fn load(work_dir: &Path) -> Result<Self> {
        let host_shared_dir = work_dir.join(HOST_SHARED_DIR_NAME);
        let shared = HostShared::load(host_shared_dir.as_path()).with_context(|| {
            format!(
                "Failed to load host-shared dir: {}",
                host_shared_dir.display()
            )
        })?;
        let keys_path = shared.dir.join(APP_KEYS);
        let keys: AppKeys = deserialize_json_file(&keys_path)
            .with_context(|| format!("Failed to load app keys from {}", keys_path.display()))?;
        Ok(Self { shared, keys })
    }

    /// Whether this app opted into dstack-gateway at all.
    pub fn gateway_enabled(&self) -> bool {
        self.shared.app_compose.gateway_enabled()
    }

    /// Validate the parts of the gateway config that can never become valid by
    /// waiting. These are deployment mistakes, not outages, so callers that
    /// retry should give up instead of looping forever.
    pub fn check_config(&self) -> Result<()> {
        gateway_app_ids(&self.keys.gateway_app_id)?;
        if self.shared.sys_config.gateway_urls.is_empty()
            && self.shared.sys_config.gateway_clusters.is_empty()
        {
            bail!("Missing gateway urls");
        }
        Ok(())
    }

    /// Register with dstack-gateway and apply the returned WireGuard config.
    pub async fn refresh(&self, force: bool) -> Result<()> {
        GatewayContext::new(&self.shared, &self.keys)
            .setup(force)
            .await
    }
}

pub async fn cmd_gateway_refresh(args: GatewayRefreshArgs) -> Result<()> {
    GatewayRefresher::load(&args.work_dir)?
        .refresh(args.force)
        .await
}

/// `allowed` may list several gateway app ids (e.g. `"<id1>,<id2>"`), or be
/// `"any"`, for which this returns `None`.
fn gateway_app_ids(allowed: &str) -> Result<Option<Vec<Vec<u8>>>> {
    if allowed == "any" {
        return Ok(None);
    }
    // The KMS only issues certificates with 20-byte app ids, so any other
    // length is a typo, or a fragment of an id split at one.
    let app_ids: Vec<_> = allowed
        .split(|c: char| !c.is_ascii_hexdigit())
        .filter_map(|id| hex::decode(id).ok())
        .filter(|id| id.len() == 20)
        .collect();
    if app_ids.is_empty() {
        bail!("no valid dstack-gateway app id in {allowed:?}");
    }
    Ok(Some(app_ids))
}

struct AppInfo {
    instance_info: InstanceInfo,
    compose_hash: [u8; 32],
    gpu_policy_hash: [u8; 32],
    init_script_hashes: Vec<Vec<u8>>,
    /// `gpu-attestation` payload, measured after key provisioning.
    gpu_attestation_event: Option<Vec<u8>>,
}

impl HostShared {
    /// Request app keys of `root_epoch` (`None` = current) from one KMS.
    async fn request_app_keys_from_kms(
        &self,
        kms_url: String,
        root_epoch: Option<u32>,
        app_epoch: Option<u32>,
        trusted_ca: Option<String>,
    ) -> Result<(AppKeys, Vec<u8>)> {
        info!("Requesting app keys of root epoch {root_epoch:?} from KMS: {kms_url}");
        let cert_pair =
            generate_self_signed_ra_cert(None).context("Failed to generate RA-TLS cert")?;
        let response = request_app_keys(
            kms_url.clone(),
            rpc::GetAppKeyRequest {
                api_version: 1,
                vm_config: self.sys_config.vm_config.clone(),
                root_epoch,
                app_epoch,
                launch_ticket: self.sys_config.launch_ticket.clone().unwrap_or_default(),
            },
            cert_pair,
            attestation_verifier(&self.sys_config)?,
            trusted_ca.clone(),
            &self.app_compose.key_provider_id,
        )
        .await
        .context("Failed to get app keys from the attested KMS")?;
        let served = response.root_epoch;
        let root_ca = trusted_ca.unwrap_or(response.ca_cert);

        let (_, ca_pem) = x509_parser::pem::parse_x509_pem(root_ca.as_bytes())
            .context("Failed to parse ca cert")?;
        let x509 = ca_pem.parse_x509().context("Failed to parse ca cert")?;
        let root_pubkey = x509.public_key().raw.to_vec();

        let keys = AppKeys {
            ca_cert: root_ca,
            disk_crypt_key: response.disk_crypt_key,
            env_crypt_key: response.env_crypt_key,
            sealed_env_key: response.sealed_env_key,
            k256_key: response.k256_key,
            k256_signature: response.k256_signature,
            gateway_app_id: response.gateway_app_id,
            key_provider: KeyProvider::Kms {
                url: kms_url,
                pubkey: root_pubkey,
                root_epoch: served,
                app_epoch: response.app_epoch,
            },
        };
        Ok((keys, response.os_image_hash))
    }

    /// Request the app keys of an older root epoch from the KMS that served
    /// `keys`.
    async fn request_historical_keys(
        &self,
        keys: &AppKeys,
        epoch: u32,
        app_epoch: u32,
    ) -> Result<AppKeys> {
        let KeyProvider::Kms { url, .. } = &keys.key_provider else {
            bail!("only KMS-provided keys have older root epochs");
        };
        Ok(self
            .request_app_keys_from_kms(
                url.clone(),
                Some(epoch),
                Some(app_epoch),
                Some(keys.ca_cert.clone()),
            )
            .await
            .with_context(|| {
                format!(
                    "failed to get the keys of root epoch {epoch}, app epoch {app_epoch}; \
                     the policy rows of those epochs must still allow this instance"
                )
            })?
            .0)
    }
}

struct Stage0<'a> {
    args: &'a SetupArgs,
    shared: HostShared,
    vmm: HostApi,
}

struct Stage1<'a> {
    args: &'a SetupArgs,
    vmm: HostApi,
    shared: HostShared,
    keys: AppKeys,
}

fn validate_key_provider_inputs(kind: KeyProviderKind, kms_urls: &[String]) -> Result<()> {
    if kind.is_kms() && kms_urls.is_empty() {
        bail!("No KMS URLs are set");
    }
    Ok(())
}

fn kms_rpc_url(base: &str) -> String {
    let base = base.trim_end_matches('/');
    if base.ends_with("/prpc") {
        base.to_string()
    } else {
        format!("{base}/prpc")
    }
}

impl<'a> Stage0<'a> {
    fn host_api(&self) -> HostApi {
        HostApi::new(
            self.shared.sys_config.host_api_url.clone(),
            self.shared.sys_config.collateral_urls().pccs,
        )
    }
    fn load(args: &'a SetupArgs) -> Result<Self> {
        let host_shared_copy_dir = args.work_dir.join(HOST_SHARED_DIR_NAME);
        // dstack-attest and the config-id verifier read host-shared files (e.g.
        // the SEV mr_config) from this dir. Export it so they don't fall back to
        // the canonical /dstack/.host-shared, which is only bind-mounted to the
        // work dir after `dstack-util setup` finishes.
        std::env::set_var(
            dstack_types::shared_filenames::HOST_SHARED_DIR_ENV,
            &host_shared_copy_dir,
        );
        let host_shared = HostShared::copy("/tmp/.host-shared".as_ref(), &host_shared_copy_dir)?;
        let host_api = HostApi::new(
            host_shared.sys_config.host_api_url.clone(),
            host_shared.sys_config.collateral_urls().pccs,
        );
        Ok(Self {
            args,
            shared: host_shared,
            vmm: host_api,
        })
    }

    fn app_keys_file(&self) -> PathBuf {
        self.shared.dir.join(APP_KEYS)
    }

    async fn request_app_keys_from_kms(&self) -> Result<AppKeys> {
        if self.shared.sys_config.kms_urls.is_empty() {
            bail!("No KMS URLs are set");
        }
        // verify_app checks the served keys against this pin.
        let app_epoch = config_id_verifier::bound_mr_config_v3()
            .context("failed to read the app epoch pin")?
            .and_then(|mr_config| mr_config.app_epoch);
        // Refuse before any key is released; verify_app enforces it again.
        if app_epoch.is_none() && detect_tee_variant()? == TeeVariant::DstackAmdSevSnp {
            bail!("amd sev-snp mr_config must pin app_epoch for the KMS key provider; upgrade the VMM");
        }
        let mut errors = vec![];
        for kms_url in &self.shared.sys_config.kms_urls {
            let kms_url = kms_rpc_url(kms_url);
            match self
                .shared
                .request_app_keys_from_kms(kms_url.clone(), None, app_epoch, None)
                .await
            {
                Ok((keys, os_image_hash)) => {
                    // Measured here, outside the per-URL request, so that a
                    // failover can never extend os-image-hash twice.
                    emit_runtime_event("os-image-hash", &os_image_hash)
                        .context("failed to extend os-image-hash to the launch measurement")?;
                    return Ok(keys);
                }
                Err(err) => {
                    warn!("failed to get app keys from KMS {kms_url}: {err:?}");
                    errors.push(format!("{kms_url}: {err:#}"));
                }
            }
        }
        Err(anyhow!(errors.join("; "))).context("failed to get app keys from KMS")
    }

    fn verify_key_provider_id(&self, provider_id: &[u8]) -> Result<()> {
        let expected_key_provider_id = &self.shared.app_compose.key_provider_id;
        if expected_key_provider_id.is_empty() {
            return Ok(());
        };
        if expected_key_provider_id != provider_id {
            bail!(
                "Unexpected key provider id: {:?}, expected: {:?}",
                hex_fmt::HexFmt(provider_id),
                hex_fmt::HexFmt(expected_key_provider_id)
            );
        }
        Ok(())
    }
    fn require_encrypted_storage(&self, provider: KeyProviderKind) -> Result<()> {
        if !parse_dstack_options(&self.shared)?.storage_encrypted {
            bail!(
                "the {} key provider requires encrypted storage",
                provider.measurement_name()
            );
        }
        Ok(())
    }

    fn get_tpm_seed(&self) -> Result<Zeroizing<[u8; 32]>> {
        let tpm = TpmContext::detect().context("failed to detect TPM context")?;

        // PCR policy: platform-specific (AWS: sha384 PCR4/7/8/12/14)
        let platform = dstack_types::Platform::detect().context("failed to detect platform")?;
        let pcr_policy =
            tpm::dstack_pcr_policy_for_platform(platform).context("unsupported TPM platform")?;

        // Try to read sealed seed (bound to boot/config/event PCRs)
        if let Some(seed) = tpm
            .unseal::<32>(tpm::SEALED_NV_INDEX, tpm::PRIMARY_KEY_HANDLE, &pcr_policy)
            .context("failed to unseal from TPM")?
        {
            info!(
                "unsealed root key seed from TPM (PCR policy: {})",
                pcr_policy.to_arg()
            );
            return Ok(Zeroizing::new(seed));
        }

        // No sealed seed exists, generate new one
        info!("no sealed seed found, generating new seed...");
        let seed = Zeroizing::new(tpm.get_random::<32>().context("TPM RNG unavailable")?);
        // Seal the new seed under the platform PCR policy
        tpm.seal(
            seed.as_ref(),
            tpm::SEALED_NV_INDEX,
            tpm::PRIMARY_KEY_HANDLE,
            &pcr_policy,
        )
        .context("failed to seal seed to TPM")?;

        Ok(seed)
    }

    async fn request_app_keys(&self, app_info: &AppInfo) -> Result<AppKeys> {
        let key_provider = self.shared.app_compose.key_provider();
        validate_key_provider_inputs(key_provider, &self.shared.sys_config.kms_urls)?;
        let (seed, provider_id) = match key_provider {
            KeyProviderKind::Kms => return self.request_app_keys_from_kms().await,
            KeyProviderKind::Local => {
                let provision = self
                    .vmm
                    .get_sealing_key()
                    .await
                    .context("failed to get SGX sealing key")?;
                (provision.sk, Some(provision.mr.to_vec()))
            }
            KeyProviderKind::SevSnp => (self.get_snp_seed(app_info)?, None),
            KeyProviderKind::TdxSeal => (self.get_tdx_seal_seed(app_info)?, None),
            KeyProviderKind::Tpm => (self.get_tpm_seed()?, None),
            KeyProviderKind::None => {
                info!("no key provider is enabled, generating temporary app keys");
                (Zeroizing::new(rand::thread_rng().gen::<[u8; 32]>()), None)
            }
        };
        gen_app_keys_from_seed(seed.as_ref(), key_provider, provider_id)
            .context("failed to generate app keys")
    }

    async fn setup_swap(&self, swap_size: u64, opts: &DstackOptions) -> Result<()> {
        match opts.storage_fs {
            FsType::Zfs => self.setup_swap_zvol(swap_size).await,
            FsType::Ext4 => self.setup_swapfile(swap_size).await,
        }
    }

    async fn setup_swapfile(&self, swap_size: u64) -> Result<()> {
        let swapfile = self.args.mount_point.join("swapfile");
        if swapfile.exists() {
            fs::remove_file(&swapfile).context("Failed to remove swapfile")?;
            info!("Removed existing swapfile");
        }
        if swap_size == 0 {
            return Ok(());
        }
        let swapfile = swapfile.display().to_string();
        info!("Creating swapfile at {swapfile} (size {swap_size} bytes)");
        let size_str = swap_size.to_string();
        cmd! {
            fallocate -l $size_str $swapfile;
            chmod 600 $swapfile;
            mkswap $swapfile;
            swapon $swapfile;
            swapon --show;
        }
        .context("Failed to enable swap on swapfile")?;
        Ok(())
    }

    async fn setup_swap_zvol(&self, swap_size: u64) -> Result<()> {
        let swapvol_path = "dstack/swap";
        let swapvol_device_path = format!("/dev/zvol/{swapvol_path}");

        if Path::new(&swapvol_device_path).exists() {
            cmd! {
                zfs set volmode=none $swapvol_path;
                zfs destroy $swapvol_path;
            }
            .context("Failed to destroy swap zvol")?;
        }

        if swap_size == 0 {
            return Ok(());
        }

        info!("Creating swap zvol at {swapvol_device_path} (size {swap_size} bytes)");

        let size_str = swap_size.to_string();
        cmd! {
            zfs create -V $size_str
                -o compression=zle
                -o logbias=throughput
                -o sync=always
                -o primarycache=metadata
                -o com.sun:auto-snapshot=false
                $swapvol_path
        }
        .with_context(|| format!("Failed to create swap zvol {swapvol_path}"))?;

        let mut count = 0u32;
        while !Path::new(&swapvol_device_path).exists() && count < 10 {
            std::thread::sleep(Duration::from_secs(1));
            count += 1;
        }
        if !Path::new(&swapvol_device_path).exists() {
            bail!("Device {swapvol_device_path} did not appear after 10 seconds");
        }

        cmd! {
            mkswap $swapvol_device_path;
            swapon $swapvol_device_path;
            swapon --show;
        }
        .context("Failed to enable swap on zvol")?;

        Ok(())
    }

    fn is_disk_initialized(&self, opts: &DstackOptions) -> Result<bool> {
        let device = &self.args.device;

        // For encrypted storage, just check if LUKS header exists
        // The filesystem check happens after the LUKS device is opened
        let has_luks = if opts.storage_encrypted {
            let status = Command::new("cryptsetup")
                .arg("isLuks")
                .arg(device)
                .status()
                .context("failed to run cryptsetup isLuks")?;
            // Any other status says nothing about the header, and a disk
            // reported as uninitialized is formatted.
            match status.code() {
                Some(0) => {
                    info!("LUKS header detected on {}", device.display());
                    true
                }
                // cryptsetup reports a damaged header like a missing one.
                Some(1) => {
                    if !is_luks_header_area_blank(device)
                        .with_context(|| format!("failed to read {}", device.display()))?
                    {
                        bail!(
                            "{} has no valid LUKS header but is not blank, refusing to format it",
                            device.display()
                        );
                    }
                    false
                }
                _ => bail!("failed to inspect {}: {status}", device.display()),
            }
        } else {
            false
        };

        // Check if filesystem exists
        let has_fs = match opts.storage_fs {
            FsType::Zfs => {
                // Check if zpool exists by trying to import it in readonly mode
                if cmd!(zpool import -N -o readonly=on dstack).is_ok() {
                    cmd!(zpool export dstack).ok();
                    info!("ZFS pool 'dstack' detected");
                    true
                } else {
                    false
                }
            }
            FsType::Ext4 if !opts.storage_encrypted => {
                // For unencrypted ext4, check the device directly
                if cmd!(blkid -s TYPE -o value $device)
                    .map(|out| out.trim() == "ext4")
                    .unwrap_or(false)
                {
                    info!("ext4 filesystem detected on {}", device.display());
                    true
                } else {
                    false
                }
            }
            FsType::Ext4 => {
                // For encrypted ext4, we can only check after LUKS is opened
                // So we rely on LUKS header presence as indicator
                has_luks
            }
        };

        // For encrypted filesystems, we can only detect the filesystem after LUKS is opened
        // So we rely on LUKS header presence as the indicator for both ext4 and ZFS
        let initialized = if opts.storage_encrypted {
            has_luks
        } else {
            has_fs
        };

        if !initialized {
            info!("No existing filesystem detected on {}", device.display());
        }
        Ok(initialized)
    }

    async fn mount_data_disk(&self, keys: &AppKeys, opts: &DstackOptions) -> Result<()> {
        let name = "dstack_data_disk";
        let mount_point = &self.args.mount_point;

        // Determine the device to use based on encryption settings
        let fs_dev = if opts.storage_encrypted {
            format!("/dev/mapper/{name}")
        } else {
            self.args.device.to_string_lossy().to_string()
        };

        cmd!(mkdir -p $mount_point).context("Failed to create mount point")?;

        let ephemeral = self.shared.app_compose.ephemeral_data_disk();
        if ephemeral {
            info!("discarding previous data disk contents (requirements.ephemeral_data_disk)");
        }
        let disk_initialized = !ephemeral && self.is_disk_initialized(opts)?;

        let has_filesystem = if opts.storage_encrypted && disk_initialized {
            info!("Mounting encrypted data disk");
            let opened = self
                .open_encrypted_volume(keys, name, opts.storage_discard, false)
                .await?;
            if !opened {
                warn!("data disk was ephemeral or not fully initialized, initializing it again");
            }
            opened
        } else {
            disk_initialized
        };

        if !has_filesystem {
            self.vmm
                .notify_q("boot.progress", "initializing data disk")
                .await;

            if !opts.storage_encrypted {
                info!("Skipping disk encryption as requested by kernel cmdline");
            } else {
                info!("Setting up disk encryption");
                // An ephemeral disk is never opened again, so nothing has to be
                // able to derive its key: no header of an earlier boot unlocks
                // with it. Without a key provider the disk has no key epochs to
                // migrate from.
                let ephemeral_keys = ephemeral.then(|| AppKeys {
                    disk_crypt_key: rand::thread_rng().gen::<[u8; 32]>().to_vec(),
                    key_provider: KeyProvider::None { key: String::new() },
                    ..keys.clone()
                });
                let keys = ephemeral_keys.as_ref().unwrap_or(keys);
                self.luks_setup(keys, name, opts.storage_discard).await?;
            }

            match opts.storage_fs {
                FsType::Zfs => {
                    info!("Creating ZFS filesystem");
                    if disk_initialized || ephemeral {
                        // An interrupted attempt or a previous boot may have
                        // left a pool label behind.
                        cmd!(zpool labelclear -f $fs_dev).ok();
                    }
                    let autotrim = if opts.storage_discard { "on" } else { "off" };
                    cmd! {
                        zpool create -o autoexpand=on -o autotrim=$autotrim -m none dstack $fs_dev;
                        zfs create -o mountpoint=$mount_point -o atime=off -o checksum=blake3 dstack/data;
                    }
                    .context("Failed to create zpool")?;
                }
                FsType::Ext4 => {
                    info!("Creating ext4 filesystem");
                    cmd!(mkfs.ext4 -F $fs_dev).context("Failed to create ext4 filesystem")?;
                    if opts.storage_discard {
                        cmd!(mount -o discard $fs_dev $mount_point)
                            .context("failed to mount ext4 filesystem with discard")?;
                    } else {
                        cmd!(mount $fs_dev $mount_point)
                            .context("failed to mount ext4 filesystem")?;
                    }
                }
            }
            // An ephemeral disk keeps the label: its key is gone after this
            // boot, so a boot without `ephemeral_data_disk` initializes it again.
            if opts.storage_encrypted && !ephemeral {
                let device = &self.args.device;
                cmd!(cryptsetup config --label= $device)
                    .context("failed to clear the LUKS initializing label")?;
            }
        } else {
            self.vmm
                .notify_q("boot.progress", "mounting data disk")
                .await;

            if !opts.storage_encrypted {
                info!("Mounting unencrypted data disk");
            }

            match opts.storage_fs {
                FsType::Zfs => {
                    cmd! {
                        zpool import dstack;
                    }
                    .context("Failed to import zpool")?;
                    let previous_autotrim = cmd!(zpool get -H -o value autotrim dstack)
                        .map(|value| value.trim().to_owned())
                        .unwrap_or_default();
                    let autotrim = if opts.storage_discard { "on" } else { "off" };
                    cmd! {
                        zpool set autotrim=$autotrim dstack;
                        zpool status dstack;
                        zpool online -e dstack $fs_dev; // triggers autoexpand
                    }
                    .context("Failed to configure zpool")?;
                    if opts.storage_discard && previous_autotrim == "off" {
                        // autotrim only covers future frees. Start an asynchronous
                        // trim on first upgrade so historical free space is returned
                        // without delaying boot.
                        if let Err(err) = cmd!(zpool trim dstack) {
                            warn!("failed to start initial zpool trim: {err}");
                        }
                    }
                    if cmd!(mountpoint -q $mount_point).is_err() {
                        cmd!(zfs mount dstack/data).context("Failed to mount zpool")?;
                    }
                }
                FsType::Ext4 => {
                    Self::mount_e2fs(&fs_dev, mount_point, opts.storage_discard)
                        .context("Failed to mount ext4 filesystem")?;
                }
            }
        }
        Ok(())
    }

    fn mount_e2fs(
        dev: &impl AsRef<Path>,
        mount_point: &impl AsRef<Path>,
        discard: bool,
    ) -> Result<()> {
        let dev = dev.as_ref();
        let mount_point = mount_point.as_ref();
        info!("Checking filesystem");

        let e2fsck_status = Command::new("e2fsck")
            .arg("-f")
            .arg("-p")
            .arg(dev)
            .status()
            .with_context(|| format!("Failed to run e2fsck on {}", dev.display()))?;

        match e2fsck_status.code() {
            Some(0 | 1) => {}
            Some(code) => {
                bail!(
                    "e2fsck exited with status {code} while checking {}",
                    dev.display()
                );
            }
            None => {
                bail!(
                    "e2fsck terminated by signal while checking {}",
                    dev.display()
                );
            }
        }

        if discard {
            cmd! {
                resize2fs $dev;
                mount -o discard $dev $mount_point;
            }
            .context("failed to resize and mount ext4 filesystem with discard")?;
        } else {
            cmd! {
                resize2fs $dev;
                mount $dev $mount_point;
            }
            .context("failed to resize and mount ext4 filesystem")?;
        }
        Ok(())
    }

    async fn luks_setup(&self, keys: &AppKeys, name: &str, discard: bool) -> Result<()> {
        luks::clear_luks_header_area(&self.args.device)
            .context("failed to clear the LUKS header area")?;
        let disk_crypt_key = hex::encode(&keys.disk_crypt_key);
        let root_hd = &self.args.device;
        info!("Formatting encrypted disk");
        let mut child = luks_format_command(root_hd)
            .stdin(Stdio::piped())
            .spawn()
            .context("Failed to start cryptsetup luksFormat")?;
        child
            .stdin
            .take()
            .context("cryptsetup stdin is unavailable")?
            .write_all(disk_crypt_key.as_bytes())
            .context("Failed to send key to cryptsetup luksFormat")?;
        if !child
            .wait()
            .context("Failed to wait for cryptsetup luksFormat")?
            .success()
        {
            bail!("Failed to setup luks volume");
        }
        if let Some(epoch) = kms_root_epoch(keys).filter(|epoch| *epoch > 0 || keys.app_epoch() > 0)
        {
            write_luks_epochs(root_hd, 0, epoch, keys.app_epoch())?;
        }
        self.open_encrypted_volume(keys, name, discard, true)
            .await?;
        Ok(())
    }

    /// Open the data disk after bringing it to the current key epochs.
    ///
    /// Returns `false`, leaving the disk closed, when it carries the
    /// initializing label, unless the disk was just formatted.
    async fn open_encrypted_volume(
        &self,
        keys: &AppKeys,
        name: &str,
        discard: bool,
        formatted: bool,
    ) -> Result<bool> {
        let root_hd = &self.args.device;
        let disk_crypt_key = hex::encode(&keys.disk_crypt_key);
        // Create a private tmpfs mount to ensure the header stays in-memory.
        let tmp_hdr_dir = "/tmp/dstack-luks-header";
        let in_mem_hdr = format!("{tmp_hdr_dir}/luks-header");
        defer! {
            // Ensure cleanup of header file and tmpfs mount.
            cmd! {
                info "Cleaning up in-memory LUKS header";
                rm -f $in_mem_hdr;
                umount $tmp_hdr_dir;
                rmdir $tmp_hdr_dir;
            }.ok();
        }
        cmd! {
            info "Mounting tmpfs for in-memory LUKS header";
            mkdir -p $tmp_hdr_dir;
            mount -t tmpfs -o size=64M,mode=0700,nosuid,nodev,noexec tmpfs $tmp_hdr_dir;
        }
        .context("Failed to mount tmpfs for the LUKS2 header")?;

        let hdr = Path::new(&in_mem_hdr);
        let header = load_luks_header(root_hd, hdr)?;
        if header.needs_format(formatted)? {
            return Ok(false);
        }
        if let Some(current) = kms_root_epoch(keys) {
            let old_key = async |root, app| {
                if formatted {
                    bail!("the LUKS header was replaced after formatting the data disk");
                }
                if !self.shared.app_compose.unsafe_allow_disk_migration() {
                    bail!(
                        "the data disk is at key epochs (root {root}, app {app}); \
                         set requirements.unsafe_allow_disk_migration to migrate it"
                    );
                }
                let old = self.shared.request_historical_keys(keys, root, app).await?;
                Ok(hex::encode(&old.disk_crypt_key))
            };
            let target = (current, keys.app_epoch());
            sync_luks_epochs(root_hd, hdr, header, &disk_crypt_key, target, old_key)
                .await
                .context("failed to migrate the data disk key")?;
        }

        info!("Opening the device");
        let mut command = Command::new("cryptsetup");
        command.args(["luksOpen", "--type", "luks2"]);
        if discard {
            command.arg("--allow-discards");
        }
        let mut child = command
            .arg("--header")
            .arg(&in_mem_hdr)
            .arg("-d-")
            .arg(root_hd)
            .arg(name)
            .stdin(Stdio::piped())
            .spawn()
            .context("Failed to start cryptsetup luksOpen")?;
        child
            .stdin
            .take()
            .context("cryptsetup stdin is unavailable")?
            .write_all(disk_crypt_key.as_bytes())
            .context("Failed to send key to cryptsetup luksOpen")?;
        if !child
            .wait()
            .context("Failed to wait for cryptsetup luksOpen")?
            .success()
        {
            bail!("Failed to open encrypted data disk");
        }

        // Wait for device mapper to create the device
        let dm_path = format!("/dev/mapper/{name}");
        for i in 0..10 {
            if std::path::Path::new(&dm_path).exists() {
                info!("Device mapper {} is ready", dm_path);
                break;
            }
            if i == 9 {
                bail!("Timed out waiting for device mapper {}", dm_path);
            }
            info!("Waiting for device mapper {}...", dm_path);
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        Ok(true)
    }

    async fn measure_app_info(&self) -> Result<AppInfo> {
        let compose_hash = sha256_file(self.shared.dir.app_compose_file())?;
        let truncated_compose_hash = truncate(&compose_hash, 20);
        let key_provider = self.shared.app_compose.key_provider();
        let mut instance_info = self.shared.instance_info.clone();
        let is_snp = detect_tee_variant()
            .map(|mode| mode == TeeVariant::DstackAmdSevSnp)
            .unwrap_or(false);

        if instance_info.app_id.is_empty() {
            instance_info.app_id = truncated_compose_hash.to_vec();
        }
        if instance_info.app_id.len() != 20 {
            bail!(
                "Invalid app id length: expected 20 bytes, got {}",
                instance_info.app_id.len()
            );
        }

        if instance_info.instance_id_seed.is_empty() {
            instance_info.instance_id_seed = {
                let mut rand_id = vec![0u8; 20];
                getrandom::fill(&mut rand_id)?;
                rand_id
            };
        } else if instance_info.instance_id_seed.len() != 20 {
            // Still used as given: rejecting or replacing it would fail the boot
            // or change the instance id of an existing CVM. The id is only
            // unique together with the app id; a seed of another length makes
            // even that depend on the platform binding.
            warn!(
                "instance_id_seed is {} bytes, expected 20",
                instance_info.instance_id_seed.len()
            );
        }
        let instance_id = if self.shared.app_compose.no_instance_id {
            vec![]
        } else {
            let mut id_path = instance_info.instance_id_seed.clone();
            id_path.extend_from_slice(&instance_info.app_id);
            if !is_snp {
                if let Some(binding) = platform_instance_binding()? {
                    info!("mixing platform per-instance binding into instance_id");
                    id_path.extend_from_slice(&binding);
                }
            }
            sha256(&id_path)[..20].to_vec()
        };
        instance_info.instance_id = instance_id.clone();
        // app_id is the deploy-time instance_info.app_id (which defaults to the
        // truncated compose hash when unset, see above). Previously the non-KMS
        // path forced the compose-derived value; now a deployment may pin an
        // explicit app_id even without a KMS. The app_id is measured into the
        // platform launch register, so a verifier sees exactly this value. With
        // no KMS to bind it, the relying party MUST gate the compose_hash
        // (which launcher build) separately from the app_id (which app).

        emit_runtime_event("system-preparing", &[])?;
        emit_runtime_event("app-id", &instance_info.app_id)?;
        emit_runtime_event("compose-hash", &compose_hash)?;
        let init_script_hashes: Vec<Vec<u8>> = self
            .shared
            .app_compose
            .init_script
            .iter()
            .map(|script| sha256(script.as_bytes()).to_vec())
            .collect();
        for script_hash in &init_script_hashes {
            emit_runtime_event("init-script-hash", script_hash)?;
        }
        let (gpu_policy_hash, gpu_attestation_event) = self
            .measure_gpu()
            .await
            .context("failed to verify GPU TEE attestation")?;

        emit_runtime_event("instance-id", &instance_id)?;
        emit_runtime_event("boot-mr-done", &[])?;

        // AWS: commit the measured app identity into PCR8 (mr_config analogue).
        // The config id is computed from measured reality (MrConfig V2), so
        // there is no host-supplied claim to cross-check later. key_provider_id
        // is the deploy-time pin from app-compose (empty = not pinned); the
        // actual provider id is enforced against the pin in
        // verify_key_provider_id.
        let aws_config_id = dstack_types::mr_config::MrConfig::V2 {
            compose_hash: &compose_hash,
            app_id: instance_info
                .app_id
                .as_slice()
                .try_into()
                .ok()
                .context("invalid app id")?,
            key_provider,
            key_provider_id: &self.shared.app_compose.key_provider_id,
        }
        .to_mr_config_id();
        dstack_attest::measure_aws_config_pcr(&aws_config_id)
            .context("failed to measure AWS config into PCR8")?;

        Ok(AppInfo {
            instance_info,
            compose_hash,
            gpu_policy_hash,
            init_script_hashes,
            gpu_attestation_event,
        })
    }

    fn verify_app_config(
        &self,
        app_info: &AppInfo,
        provider: KeyProviderKind,
        provider_id: &[u8],
        app_epoch: Option<u32>,
    ) -> Result<()> {
        config_id_verifier::verify_mr_config_id(config_id_verifier::LocalMrConfigValues {
            compose_hash: &app_info.compose_hash,
            gpu_policy_hash: &app_info.gpu_policy_hash,
            init_script_hashes: &app_info.init_script_hashes,
            app_id: &app_info
                .instance_info
                .app_id
                .as_slice()
                .try_into()
                .ok()
                .context("Invalid app id")?,
            instance_id: &app_info.instance_info.instance_id,
            key_provider: provider,
            key_provider_id: provider_id,
            app_epoch,
        })?;
        self.verify_key_provider_id(provider_id)
    }

    fn verify_app(&self, app_info: &AppInfo, keys: &AppKeys) -> Result<()> {
        let app_epoch = kms_app_epoch(keys);
        self.verify_app_config(
            app_info,
            keys.key_provider.kind(),
            keys.key_provider.id(),
            app_epoch,
        )?;
        let kp_info = KeyProviderInfo::new(
            keys.key_provider.kind().measurement_name().into(),
            hex::encode(keys.key_provider.id()),
        );
        emit_key_provider_info(&kp_info)?;
        if let Some(app_epoch) = app_epoch {
            emit_runtime_event("app-epoch", &app_epoch.to_be_bytes())?;
        }
        Ok(())
    }

    async fn persist_instance_info(&self, instance_info: &InstanceInfo) -> Result<()> {
        if self.shared.sys_config.host_api_url.is_none() {
            bail!("persisting the instance info requires the host API");
        }
        self.vmm
            .notify("instance.info", &serde_json::to_string(instance_info)?)
            .await
            .context("failed to persist the instance info")
    }

    async fn setup_fs(self) -> Result<Stage1<'a>> {
        let app_info = self
            .measure_app_info()
            .await
            .context("Failed to measure app info")?;
        if self.shared.app_compose.key_provider().is_kms() {
            cmd_show_mrs()?;
        }
        self.vmm
            .notify_q("boot.progress", "requesting app keys")
            .await;
        let app_keys = self
            .request_app_keys(&app_info)
            .await
            .context("Failed to request app keys")?;
        if app_keys.disk_crypt_key.is_empty() {
            bail!("Failed to get valid key phrase from KMS");
        }
        // The GPU gate already passed before the keys were requested; only its
        // event is measured here. The payload hashes nvattest output made with
        // a fresh nonce, so it differs on every boot. Extending it before the
        // TPM key provider unseals would change PCR14, which the seed is sealed
        // to, and the CVM could never unseal its keys again after a reboot.
        if let Some(event) = &app_info.gpu_attestation_event {
            emit_runtime_event("gpu-attestation", event)
                .context("failed to emit GPU attestation event")?;
        }

        self.verify_app(&app_info, &app_keys)
            .context("Failed to verify app")?;

        // Save app keys
        let keys_json = serde_json::to_string(&app_keys).context("Failed to serialize app keys")?;
        safe_write_with_mode(self.app_keys_file(), keys_json, 0o600)
            .context("Failed to write app keys")?;

        // Parse kernel command line options
        let opts = parse_dstack_options(&self.shared).context("Failed to parse kernel cmdline")?;
        emit_runtime_event("storage-fs", opts.storage_fs.to_string().as_bytes())?;
        // The cmdline is not measured on every platform (e.g. GCP TDX).
        emit_runtime_event(
            "storage-encrypted",
            if opts.storage_encrypted { b"1" } else { b"0" },
        )?;
        info!(
            "Filesystem options: encryption={}, filesystem={:?}",
            opts.storage_encrypted, opts.storage_fs
        );

        // The tdx-seal key is bound to the instance id, so a seed generated on
        // this boot must reach the host before it is used to format the disk.
        if self.shared.app_compose.key_provider() == KeyProviderKind::TdxSeal
            && self.shared.instance_info.instance_id_seed.is_empty()
        {
            self.persist_instance_info(&app_info.instance_info).await?;
        }
        self.mount_data_disk(&app_keys, &opts).await?;
        self.setup_swap(self.shared.app_compose.swap_size, &opts)
            .await?;
        self.vmm
            .notify_q(
                "instance.info",
                &serde_json::to_string(&app_info.instance_info)?,
            )
            .await;
        emit_runtime_event("system-ready", &[])?;
        self.vmm.notify_q("boot.progress", "data disk ready").await;

        if !self.shared.app_compose.key_provider().is_kms() {
            cmd_show_mrs()?;
        }
        Ok(Stage1 {
            args: self.args,
            shared: self.shared,
            vmm: self.vmm,
            keys: app_keys,
        })
    }
}

impl Stage1<'_> {
    /// Decrypt the host-supplied env, preferring the sealed format.
    async fn decrypt_env(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let current_secret = self.keys.sealed_env_key.as_slice();
        if let Some(sealed_env) = &self.shared.sealed_env {
            let envelope: SealedEnv =
                serde_json::from_slice(sealed_env).context("failed to parse sealed env")?;
            if envelope.version != 1 {
                bail!("unsupported sealed env version: {}", envelope.version);
            }
            if envelope.enc.len() != 32 {
                bail!("sealed env encapsulated key must be 32 bytes");
            }
            let payload = [envelope.enc, envelope.ciphertext].concat();
            let (current_root, current_app) = (self.keys.root_epoch(), self.keys.app_epoch());
            if envelope.root_epoch > current_root || envelope.app_epoch > current_app {
                bail!(
                    "sealed env epoch (root {}, app {}) exceeds current epoch (root {current_root}, app {current_app})",
                    envelope.root_epoch,
                    envelope.app_epoch
                );
            }
            let historical;
            let secret = if envelope.root_epoch == current_root && envelope.app_epoch == current_app
            {
                current_secret
            } else {
                historical = self
                    .shared
                    .request_historical_keys(&self.keys, envelope.root_epoch, envelope.app_epoch)
                    .await?;
                historical.sealed_env_key.as_slice()
            };
            let plaintext = crate::crypto::sealed_env_decrypt(
                secret,
                &sealed_env_info_at_epochs(envelope.root_epoch, envelope.app_epoch),
                &payload,
            )?;
            if envelope.root_epoch == current_root && envelope.app_epoch == current_app {
                return Ok((plaintext, Vec::new()));
            }
            let sealed = seal_env_at_epochs(current_secret, current_root, current_app, &plaintext)?;
            return Ok((plaintext, sealed));
        }
        let ciphertext = &self.shared.encrypted_env;
        let current_key = env_crypt_key(&self.keys.env_crypt_key)?;
        let plaintext = match dh_decrypt(current_key, ciphertext) {
            Ok(plaintext) => return Ok((plaintext, Vec::new())),
            Err(_) => {
                let current = self.keys.root_epoch();
                // Legacy encryption is only issued at app epoch zero.
                let epochs = (0..=current)
                    .rev()
                    .filter(|root| *root != current || self.keys.app_epoch() != 0);
                decrypt_historical_env(ciphertext, epochs, async |root| {
                    Ok(self
                        .shared
                        .request_historical_keys(&self.keys, root, 0)
                        .await?
                        .env_crypt_key)
                })
                .await?
            }
        };
        let sealed = seal_env_at_epochs(
            current_secret,
            self.keys.root_epoch(),
            self.keys.app_epoch(),
            &plaintext,
        )?;
        Ok((plaintext, sealed))
    }

    fn write_env_file(&self, env_vars: &BTreeMap<String, String>) -> Result<()> {
        info!("Writing env");
        safe_write_with_mode(
            self.shared.dir.join(DECRYPTED_ENV),
            crate::parse_env_file::convert_env_to_str(env_vars),
            0o600,
        )
        .context("Failed to write decrypted env file")?;
        let env_json = serde_json::to_vec(env_vars).context("Failed to serialize decrypted env")?;
        safe_write_with_mode(self.shared.dir.join(DECRYPTED_ENV_JSON), env_json, 0o600)
            .context("Failed to write decrypted env file")?;
        Ok(())
    }

    async fn unseal_env_vars(&self) -> Result<BTreeMap<String, String>> {
        let allowed_envs =
            crate::parse_env_file::parse_allowed_envs(&self.shared.app_compose.allowed_envs)?;
        let (decrypted_env, sealed) =
            if self.shared.sealed_env.is_none() && self.shared.encrypted_env.is_empty() {
                info!("No encrypted env, using default");
                (Default::default(), Vec::new())
            } else {
                info!("Processing encrypted env");
                let (plaintext, sealed) = self.decrypt_env().await?;
                (
                    crate::parse_env_file::parse_env(&plaintext, &allowed_envs)?,
                    sealed,
                )
            };
        self.write_env_file(&decrypted_env)?;
        // Sent on every boot, empty when nothing changed: it closes the host's
        // env update window, which must be shut before any application code
        // runs, or that code could replace the env the next boot reads.
        close_env_window(
            || self.vmm.update_sealed_env(sealed.clone()),
            &ENV_WINDOW_RETRY_DELAYS,
        )
        .await?;
        Ok(decrypted_env)
    }

    async fn setup(&self) -> Result<()> {
        let _envs = self.unseal_env_vars().await?;
        self.link_files()?;
        self.setup_socket_dir()?;
        self.setup_guest_agent_config()?;
        self.vmm
            .notify_q("boot.progress", "setting up dstack-gateway")
            .await;
        if let Err(error) = GatewayContext::new(&self.shared, &self.keys)
            .setup(true)
            .await
        {
            warn!(
                "dstack-gateway registration is unavailable during boot; continuing without a route: {error:#}"
            );
            // Boot no longer fails here, so a guest log line would be the only
            // trace of it: the VM would report a clean boot while having no
            // ingress at all. Report it to the host so the degraded state is
            // visible from the VMM. The gateway checker clears this once it
            // manages to register.
            self.vmm
                .notify_q(
                    "boot.error",
                    &format!(
                        "dstack-gateway registration failed, the app has no ingress route: {error:#}"
                    ),
                )
                .await;
        }
        self.vmm
            .notify_q("boot.progress", "setting up docker")
            .await;
        self.setup_docker_registry()?;
        Ok(())
    }

    fn link_files(&self) -> Result<()> {
        let work_dir = &self.args.work_dir;
        cmd! {
            cd $work_dir;
            ln -sf ${HOST_SHARED_DIR_NAME}/${APP_COMPOSE};
            ln -sf ${HOST_SHARED_DIR_NAME}/${USER_CONFIG} user_config;
        }?;
        Ok(())
    }

    /// Setup socket directory for dstack-guest-agent.
    fn setup_socket_dir(&self) -> Result<()> {
        info!("Setting up socket directory");
        fs::create_dir_all("/var/run/dstack").context("Failed to create socket directory")?;
        Ok(())
    }

    fn setup_guest_agent_config(&self) -> Result<()> {
        info!("Setting up guest agent config");
        let data_disks = ["/".as_ref() as &Path, self.args.mount_point.as_ref()];
        let config = serde_json::json!({
            "default": {
                "core": {
                    "data_disks": data_disks,
                }
            }
        });
        // /dstack/agent.json
        let agent_config = self.args.work_dir.join("agent.json");
        fs::write(agent_config, serde_json::to_string_pretty(&config)?)?;
        Ok(())
    }

    fn setup_docker_registry(&self) -> Result<()> {
        info!("Setting up docker registry");
        let registry_url = self
            .shared
            .sys_config
            .docker_registry
            .as_deref()
            .unwrap_or_default();
        if registry_url.is_empty() {
            return Ok(());
        }
        info!("Docker registry: {}", registry_url);
        const DAEMON_ENV_FILE: &str = "/etc/docker/daemon.json";
        let mut daemon_env: Value = if fs::metadata(DAEMON_ENV_FILE).is_ok() {
            let daemon_env = fs::read_to_string(DAEMON_ENV_FILE)?;
            serde_json::from_str(&daemon_env).context("Failed to parse daemon.json")?
        } else {
            serde_json::json!({})
        };
        if !daemon_env.is_object() {
            bail!("Invalid daemon.json");
        }
        daemon_env["registry-mirrors"] =
            Value::Array(vec![serde_json::Value::String(registry_url.to_string())]);
        fs::write(DAEMON_ENV_FILE, serde_json::to_string(&daemon_env)?)?;
        Ok(())
    }
}

/// Waits between attempts to close the env update window.
const ENV_WINDOW_RETRY_DELAYS: [Duration; 4] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
];

/// Close the host's env update window, retrying `update` after each delay
/// while the host gives no answer. Fails if the window may still be open.
async fn close_env_window<F, Fut>(mut update: F, delays: &[Duration]) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    for delay in delays {
        match update().await {
            Ok(()) => return Ok(()),
            Err(err) => warn!("failed to close the env update window, retrying: {err:#}"),
        }
        tokio::time::sleep(*delay).await;
    }
    update().await.context(
        "the host did not confirm that the env update window is closed; refusing to start applications",
    )
}

async fn decrypt_historical_env<I, F, Fut>(
    ciphertext: &[u8],
    epochs: I,
    mut key_at: F,
) -> Result<Vec<u8>>
where
    I: IntoIterator<Item = u32>,
    F: FnMut(u32) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<u8>>>,
{
    for epoch in epochs {
        let decrypted = key_at(epoch)
            .await
            .and_then(|key| dh_decrypt(env_crypt_key(&key)?, ciphertext));
        match decrypted {
            Ok(plaintext) => return Ok(plaintext),
            Err(err) => warn!("failed to open legacy env at root epoch {epoch}: {err:#}"),
        }
    }
    bail!("failed to decrypt legacy env with accessible historical keys")
}

fn kms_root_epoch(keys: &AppKeys) -> Option<u32> {
    match keys.key_provider {
        KeyProvider::Kms { root_epoch, .. } => Some(root_epoch),
        _ => None,
    }
}

fn kms_app_epoch(keys: &AppKeys) -> Option<u32> {
    match keys.key_provider {
        KeyProvider::Kms { app_epoch, .. } => Some(app_epoch),
        _ => None,
    }
}

#[cfg(test)]
fn test_app_compose(manifest_version: serde_json::Value, platforms: Option<&[&str]>) -> AppCompose {
    let mut value = serde_json::json!({
        "manifest_version": manifest_version,
        "name": "test",
        "runner": "docker-compose"
    });
    if platforms.is_some() {
        value["requirements"] = serde_json::json!({});
    }
    if let Some(platforms) = platforms {
        value["requirements"]["platforms"] = serde_json::json!(platforms);
    }
    serde_json::from_value(value).unwrap()
}

/// The single hop between `requirements.health_check` and
/// `RegisterCvmRequest.health_check`. Nothing else connects the app's manifest
/// to the gateway's behaviour, so if this is wrong the feature is inert
/// fleet-wide and nothing else fails.
#[test]
fn health_check_opt_in_reaches_registration() {
    let opted_in =
        compose_with_health_check("docker-compose", serde_json::json!({"health_check": true}));
    assert!(health_check_requested(&opted_in));

    let opted_out =
        compose_with_health_check("docker-compose", serde_json::json!({"health_check": false}));
    assert!(!health_check_requested(&opted_out));
}

/// An app that says nothing must register as "do not poll me", not as an
/// opt-in by omission.
#[test]
fn an_app_that_says_nothing_does_not_ask_to_be_polled() {
    let no_requirements = test_app_compose(serde_json::json!("3"), None);
    assert!(!health_check_requested(&no_requirements));

    // Requirements present, but carrying something other than health_check.
    let other_requirements = test_app_compose(serde_json::json!("3"), Some(&["dstack-tdx"]));
    assert!(!health_check_requested(&other_requirements));
}

/// An app that opts into health gating, with `overrides` merged over the
/// `requirements` object so a case can vary one field without restating it.
///
/// The compose file deliberately declares no `healthcheck:`. Whether the
/// containers can be judged is the runtime's answer, given by the guest agent,
/// not something read out of the YAML here -- so a fixture without one has to
/// pass validation.
#[cfg(test)]
fn compose_with_health_check(runner: &str, overrides: serde_json::Value) -> AppCompose {
    let mut requirements = serde_json::json!({"health_check": true});
    for (key, value) in overrides.as_object().expect("an object of overrides") {
        requirements[key] = value.clone();
    }
    serde_json::from_value(serde_json::json!({
        "manifest_version": "3",
        "name": "health-app",
        "runner": runner,
        "docker_compose_file": "services:\n  web:\n    image: app:1\n",
        "requirements": requirements,
    }))
    .unwrap()
}

#[test]
fn health_check_on_a_container_runner_needs_no_health_status_file() {
    let compose = compose_with_health_check("docker-compose", serde_json::json!({}));
    verify_manifest_feature_requirements(&compose).unwrap();
}

/// The `bash` runner starts no containers, so the container fallback has
/// nothing to look at and would answer healthy forever. That is exactly the
/// silent no-op the opt-in exists to avoid.
#[test]
fn health_check_without_containers_to_judge_is_rejected() {
    let compose = compose_with_health_check("bash", serde_json::json!({}));
    let err = verify_manifest_feature_requirements(&compose).unwrap_err();
    assert!(
        err.to_string().contains("needs health_status_file"),
        "unexpected error: {err}"
    );
}

#[test]
fn a_bash_runner_with_a_health_status_file_is_accepted() {
    let compose = compose_with_health_check(
        "bash",
        serde_json::json!({"health_status_file": "/dstack/health"}),
    );
    verify_manifest_feature_requirements(&compose).unwrap();
}

/// The agent runs in the guest rootfs, so a relative path resolves against
/// whatever its working directory happens to be.
#[test]
fn a_relative_health_status_file_is_rejected() {
    let compose = compose_with_health_check(
        "docker-compose",
        serde_json::json!({"health_status_file": "health"}),
    );
    let err = verify_manifest_feature_requirements(&compose).unwrap_err();
    assert!(
        err.to_string().contains("absolute path"),
        "unexpected error: {err}"
    );
}

/// Declared but switched off must not be validated as if it were on: turning
/// gating off during an incident should not also have to be a config rewrite.
/// Both of the surviving checks would reject this fixture with the flag on.
#[test]
fn a_disabled_health_check_is_not_validated() {
    let compose = compose_with_health_check(
        "bash",
        serde_json::json!({"health_check": false, "health_status_file": "relative"}),
    );
    verify_manifest_feature_requirements(&compose).unwrap();
}

/// `requirements` is `deny_unknown_fields`, so a guest image that predates the
/// field refuses the deployment instead of ignoring the request.
#[test]
fn an_unknown_requirements_field_is_refused() {
    let parsed = serde_json::from_value::<AppCompose>(serde_json::json!({
        "manifest_version": "3",
        "name": "health-app",
        "runner": "docker-compose",
        "requirements": { "health_check_v2": { "enabled": true } },
    }));
    assert!(
        parsed.is_err(),
        "unknown requirements fields must fail closed"
    );
}

#[test]
fn test_manifest_version_policy_rejects_above_guest_max() {
    let app_compose = test_app_compose(serde_json::json!("4"), None);
    let err = verify_manifest_version(&app_compose).unwrap_err();
    assert!(err.to_string().contains("Unsupported manifest_version"));
}

#[test]
fn test_requirements_require_v3_manifest() {
    let app_compose = test_app_compose(serde_json::json!("2"), Some(&["dstack-tdx"]));
    let err = verify_manifest_feature_requirements(&app_compose).unwrap_err();
    assert!(err.to_string().contains("requires manifest_version"));
}

#[test]
fn test_nerdctl_compose_requires_v3_manifest() {
    let mut app_compose = test_app_compose(serde_json::json!(2), None);
    app_compose.runner = "nerdctl-compose".to_string();
    let err = verify_manifest_feature_requirements(&app_compose).unwrap_err();
    assert!(err.to_string().contains("nerdctl-compose requires"));

    app_compose.manifest_version = "3".to_string();
    verify_manifest_feature_requirements(&app_compose).unwrap();
}

#[test]
fn test_multiple_init_scripts_require_v3_manifest() {
    let mut app_compose = test_app_compose(serde_json::json!(2), None);
    app_compose.init_script = vec!["echo one".into(), "echo two".into()];
    let err = verify_manifest_feature_requirements(&app_compose).unwrap_err();
    assert!(err
        .to_string()
        .contains("multiple init scripts require manifest_version"));

    app_compose.manifest_version = "3".into();
    verify_manifest_feature_requirements(&app_compose).unwrap();
}

#[test]
fn test_snapshotter_is_rejected_for_other_runners() {
    let mut app_compose = test_app_compose(serde_json::json!("3"), None);
    app_compose.snapshotter = Some(dstack_types::ContainerSnapshotter::Stargz);
    let err = verify_manifest_feature_requirements(&app_compose).unwrap_err();
    assert!(err
        .to_string()
        .contains("snapshotter is only supported by the nerdctl-compose runner"));
}

#[test]
fn test_platform_requirements_accept_matching_platform() {
    let app_compose = test_app_compose(
        serde_json::json!("3"),
        Some(&["dstack-gcp-tdx", "dstack-tdx"]),
    );
    verify_platform_requirements(&app_compose, TeeVariant::DstackGcpTdx).unwrap();
    verify_platform_requirements(&app_compose, TeeVariant::DstackTdx).unwrap();
}

#[test]
fn test_platform_requirements_reject_non_matching_platform() {
    let app_compose = test_app_compose(serde_json::json!("3"), Some(&["dstack-gcp-tdx"]));
    let err = verify_platform_requirements(&app_compose, TeeVariant::DstackAmdSevSnp).unwrap_err();
    assert!(err.to_string().contains("Unsupported attestation platform"));
}

#[test]
fn test_platform_requirements_require_v3_manifest() {
    let app_compose = test_app_compose(serde_json::json!("2"), Some(&["dstack-gcp-tdx"]));
    let err = verify_manifest_feature_requirements(&app_compose).unwrap_err();
    assert!(err.to_string().contains("requires manifest_version"));
}

#[test]
fn test_empty_requirements_require_v3_manifest() {
    let app_compose: AppCompose = serde_json::from_value(serde_json::json!({
        "manifest_version": "2",
        "name": "test",
        "runner": "docker-compose",
        "requirements": {}
    }))
    .unwrap();
    let err = verify_manifest_feature_requirements(&app_compose).unwrap_err();
    assert!(err.to_string().contains("requires manifest_version"));
}

#[test]
fn test_platform_requirements_omitted_accepts_any_platform() {
    let app_compose = test_app_compose(serde_json::json!("3"), None);
    verify_platform_requirements(&app_compose, TeeVariant::DstackAmdSevSnp).unwrap();
}

#[test]
fn test_platform_requirements_explicit_empty_rejects_all_platforms() {
    let app_compose = test_app_compose(serde_json::json!("3"), Some(&[]));
    let err = verify_platform_requirements(&app_compose, TeeVariant::DstackTdx).unwrap_err();
    assert!(err.to_string().contains("Unsupported attestation platform"));

    let app_compose = test_app_compose(serde_json::json!("2"), Some(&[]));
    let err = verify_manifest_feature_requirements(&app_compose).unwrap_err();
    assert!(err.to_string().contains("requires manifest_version"));
}

#[test]
fn test_platform_requirements_reject_invalid_platform_value() {
    let app_compose = test_app_compose(serde_json::json!("3"), Some(&["gcptdx"]));
    let err = verify_platform_requirements(&app_compose, TeeVariant::DstackTdx).unwrap_err();
    assert!(err
        .to_string()
        .contains("Invalid requirements.platforms[0]"));
}

#[test]
fn test_tdx_measure_acpi_tables_requirement_matches_vm_config() {
    let app_compose: AppCompose = serde_json::from_value(serde_json::json!({
        "manifest_version": "3",
        "name": "test",
        "runner": "docker-compose",
        "requirements": {
            "tdx_measure_acpi_tables": true
        }
    }))
    .unwrap();
    verify_tdx_measure_acpi_tables_requirement(&app_compose, r#"{}"#, TeeVariant::DstackTdx)
        .unwrap();
    let err = verify_tdx_measure_acpi_tables_requirement(
        &app_compose,
        r#"{"tdx_attestation_variant":"lite"}"#,
        TeeVariant::DstackTdx,
    )
    .unwrap_err();
    assert!(err.to_string().contains("tdx_measure_acpi_tables=true"));

    let app_compose: AppCompose = serde_json::from_value(serde_json::json!({
        "manifest_version": "3",
        "name": "test",
        "runner": "docker-compose",
        "requirements": {
            "tdx_measure_acpi_tables": false
        }
    }))
    .unwrap();
    verify_tdx_measure_acpi_tables_requirement(
        &app_compose,
        r#"{"tdx_attestation_variant":"lite"}"#,
        TeeVariant::DstackTdx,
    )
    .unwrap();
    let err =
        verify_tdx_measure_acpi_tables_requirement(&app_compose, r#"{}"#, TeeVariant::DstackTdx)
            .unwrap_err();
    assert!(err.to_string().contains("tdx_measure_acpi_tables=false"));
}

#[test]
fn test_tdx_measure_acpi_tables_requirement_ignored_on_non_tdx() {
    let app_compose: AppCompose = serde_json::from_value(serde_json::json!({
        "manifest_version": "3",
        "name": "test",
        "runner": "docker-compose",
        "requirements": {
            "tdx_measure_acpi_tables": true
        }
    }))
    .unwrap();
    verify_tdx_measure_acpi_tables_requirement(
        &app_compose,
        r#"{"tdx_attestation_variant":"lite"}"#,
        TeeVariant::DstackAmdSevSnp,
    )
    .unwrap();
}

#[cfg(test)]
const TEST_LAUNCH_TOKEN: &str = "unit-test-launch-token-0000000001";
#[cfg(test)]
// sha256("dstack-launch-token/v1:" || TEST_LAUNCH_TOKEN)
const TEST_LAUNCH_TOKEN_HASH: &str =
    "28faa1319055d733ad9651f5ab7689c15b04609846bcd27b3c5bc8df6246f5a3";

#[test]
fn test_launch_token_requirement_accepts_matching_token() {
    verify_launch_token_requirement(TEST_LAUNCH_TOKEN_HASH, TEST_LAUNCH_TOKEN).unwrap();
}

#[test]
fn test_launch_token_requirement_rejects_wrong_token() {
    let err = verify_launch_token_requirement(
        TEST_LAUNCH_TOKEN_HASH,
        "wrong-launch-token-00000000000001",
    )
    .unwrap_err();
    assert!(err.to_string().contains("launch token mismatch"));
}

#[test]
fn test_launch_token_requirement_rejects_short_token() {
    // sha256("dstack-launch-token/v1:test"): a matching but brute-forceable
    // token must be rejected.
    let err = verify_launch_token_requirement(
        "e128cf5f3c3633d3a1f450d3d4bece260b20f9afb667de4bbff6dd985f1e5d1a",
        "test",
    )
    .unwrap_err();
    assert!(err.to_string().contains("launch token too short"));
    let err = verify_launch_token_requirement(TEST_LAUNCH_TOKEN_HASH, "").unwrap_err();
    assert!(err.to_string().contains("launch token too short"));
    // 31 bytes is one short of the minimum.
    let err = verify_launch_token_requirement(TEST_LAUNCH_TOKEN_HASH, &"a".repeat(31)).unwrap_err();
    assert!(err.to_string().contains("launch token too short"));
}

#[test]
fn test_launch_token_requirement_rejects_invalid_hash() {
    let err = verify_launch_token_requirement("zz", TEST_LAUNCH_TOKEN).unwrap_err();
    assert!(err.to_string().contains("not a hex string"));
    let err = verify_launch_token_requirement("9f86d0", TEST_LAUNCH_TOKEN).unwrap_err();
    assert!(err.to_string().contains("expected 32-byte sha256 hex"));
}

#[test]
fn test_launch_token_from_user_config_extracts_token() {
    let user_config = r#"{"dstack":{"launch_token":"test"},"app":{"foo":"bar"}}"#;
    assert_eq!(launch_token_from_user_config(user_config).unwrap(), "test");
}

#[test]
fn test_launch_token_from_user_config_rejects_missing_or_invalid_token() {
    let err = launch_token_from_user_config(r#"{}"#).unwrap_err();
    assert!(err.to_string().contains("missing dstack.launch_token"));
    let err = launch_token_from_user_config(r#"{"dstack":{}}"#).unwrap_err();
    assert!(err.to_string().contains("missing dstack.launch_token"));
    let err = launch_token_from_user_config(r#"{"dstack":{"launch_token":42}}"#).unwrap_err();
    assert!(err.to_string().contains("not a string"));
    let err = launch_token_from_user_config("not json").unwrap_err();
    assert!(err
        .to_string()
        .contains("failed to parse user_config as JSON"));
}

/// `dstack.storage_encrypted` decides whether the data disk is written in the
/// clear, so a value nobody meant must not be taken for either answer.
#[test]
fn storage_encryption_takes_exact_spellings_and_the_last_one_counts() {
    let encrypted =
        |cmdline: &str| parse_dstack_cmdline(cmdline).map(|options| options.storage_encrypted);
    assert!(encrypted("console=ttyS0\n").unwrap());
    for (off, on) in [("0", "1"), ("false", "true"), ("no", "yes"), ("off", "on")] {
        let off = format!("dstack.storage_encrypted={off}");
        let on = format!("dstack.storage_encrypted={on}");
        assert!(!encrypted(&format!("{on} {off}\n")).unwrap(), "{off}");
        assert!(encrypted(&format!("{off} {on}\n")).unwrap(), "{on}");
    }
    for value in ["", "2", "FALSE", "Off", "\"0\"", "0,1"] {
        let cmdline = format!("dstack.storage_encrypted={value}");
        assert!(encrypted(&cmdline).is_err(), "{cmdline}");
    }
}

/// Each refused case differs from an accepted one in a single input.
#[test]
fn secure_time_needs_a_tsc_the_host_cannot_move() {
    use TeeVariant::*;

    let accepts = |platform, secure_tsc: Option<&str>, clocksource: Option<&str>| {
        let sysfs = tempfile::tempdir().unwrap();
        let system = sysfs.path().join("devices/system");
        for (dir, file, content) in [
            ("cpu/sev", "secure_tsc", secure_tsc),
            (
                "clocksource/clocksource0",
                "current_clocksource",
                clocksource,
            ),
        ] {
            fs::create_dir_all(system.join(dir)).unwrap();
            if let Some(content) = content {
                fs::write(system.join(dir).join(file), content).unwrap();
            }
        }
        verify_secure_clock(platform, sysfs.path()).is_ok()
    };
    let (one, tsc) = (Some("1\n"), Some("tsc\n"));
    assert!(accepts(DstackTdx, None, tsc));
    assert!(accepts(DstackGcpTdx, None, tsc));
    assert!(accepts(DstackAmdSevSnp, one, tsc));

    for clocksource in [Some("kvm-clock\n"), None] {
        assert!(!accepts(DstackTdx, None, clocksource));
        assert!(!accepts(DstackGcpTdx, None, clocksource));
        assert!(!accepts(DstackAmdSevSnp, one, clocksource));
    }
    for secure_tsc in [Some("0\n"), None] {
        assert!(!accepts(DstackAmdSevSnp, secure_tsc, tsc));
    }
    assert!(!accepts(DstackAwsNitroTpm, one, tsc));
    assert!(!accepts(DstackNitroEnclave, one, tsc));
}

#[cfg(test)]
mod kms_provider_inventory_tests {
    use super::{kms_rpc_url, validate_key_provider_inputs};
    use dstack_types::KeyProviderKind;

    #[test]
    fn normalizes_kms_rpc_urls_once() {
        assert_eq!(kms_rpc_url("https://kms.test"), "https://kms.test/prpc");
        assert_eq!(kms_rpc_url("https://kms.test/"), "https://kms.test/prpc");
        assert_eq!(
            kms_rpc_url("https://kms.test/prpc"),
            "https://kms.test/prpc"
        );
        assert_eq!(
            kms_rpc_url("https://kms.test/prpc/"),
            "https://kms.test/prpc"
        );
    }

    #[test]
    fn local_key_providers_do_not_require_kms_inventory() {
        let no_urls = Vec::new();
        assert!(validate_key_provider_inputs(KeyProviderKind::Local, &no_urls).is_ok());
        assert!(validate_key_provider_inputs(KeyProviderKind::Tpm, &no_urls).is_ok());
        assert!(validate_key_provider_inputs(KeyProviderKind::None, &no_urls).is_ok());
        let error = validate_key_provider_inputs(KeyProviderKind::Kms, &no_urls).unwrap_err();
        assert!(error.to_string().contains("No KMS URLs are set"));
    }
}

#[cfg(test)]
mod wg_key_proof_tests {
    use super::{build_wg_key_proof, wg_key_proof, InfoResponse};
    use anyhow::anyhow;

    const CLIENT_SK: &str = "WCwzH5ldiytV13648mAYDqvo3TJ7oVO0uk6a+PQRaFM=";
    const CLIENT_PK: &str = "un2Su94T3QglHE4DiL4ZrZ2iCIDhZlF2cS71h1pXUlo=";
    const GATEWAY_SK: &str = "aP33GjsVN0Pz8E4gsggEIjf7Z3f+g2Pn6/+5QMnG0GI=";
    const GATEWAY_PK: &str = "yZccXHB08kzYxfvKq/OXUiGSOwpSTrvZuQ05XmxA5wI=";

    fn info(wg_public_key: &str) -> anyhow::Result<InfoResponse> {
        Ok(InfoResponse {
            wg_public_key: wg_public_key.to_string(),
            ..Default::default()
        })
    }

    fn identity() -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
        Ok((vec![1; 20], vec![2; 20]))
    }

    #[test]
    fn attaches_proof_when_gateway_reports_its_key() {
        let proof = build_wg_key_proof(info(GATEWAY_PK), CLIENT_SK, identity).unwrap();
        assert_eq!(proof.gateway_public_key, GATEWAY_PK);
        wg_key_proof::verify(&proof, GATEWAY_SK, CLIENT_PK, &[1; 20], &[2; 20]).unwrap();
    }

    #[test]
    fn skips_proof_for_older_or_unreachable_gateways() {
        assert!(build_wg_key_proof(info(""), CLIENT_SK, identity).is_none());
        assert!(build_wg_key_proof(Err(anyhow!("down")), CLIENT_SK, identity).is_none());
    }

    #[test]
    fn skips_proof_it_cannot_build() {
        let no_identity = || Err(anyhow!("no app info"));
        assert!(build_wg_key_proof(info(GATEWAY_PK), CLIENT_SK, no_identity).is_none());
        assert!(build_wg_key_proof(info("garbage"), CLIENT_SK, identity).is_none());
    }
}

#[cfg(test)]
mod gateway_registration_refresh_tests {
    use super::{
        carry_cluster_preference, gateway_app_ids, gateway_rpc_url, order_by_stickiness,
        parse_wg_ip, parse_wg_public_key, record_accepting_url, render_wireguard_config,
        validate_wg_endpoint, wireguard_endpoint_filters, wireguard_endpoint_hosts,
        GatewayKeyStore, IssuedClientCerts, WgPresharedKey, WireGuardConfig, WireGuardPeer,
    };
    use std::os::unix::fs::PermissionsExt as _;

    fn key_store(cert_not_after: u64) -> GatewayKeyStore {
        GatewayKeyStore {
            client_cert: "sentinel-client-cert".into(),
            client_cert_with_quote: "sentinel-quoted-cert".into(),
            client_key: "sentinel-client-key".into(),
            cert_not_after,
            wg_sk: "sentinel-wg-private".into(),
            wg_pk: "sentinel-wg-public".into(),
            wg_psk: Some(WgPresharedKey::from_bytes(&[0x5a; 32]).unwrap()),
            last_url: None,
        }
    }

    fn urls(list: &[&str]) -> Vec<String> {
        list.iter().map(|url| url.to_string()).collect()
    }

    fn ordered(list: &[String], last: Option<&str>) -> Vec<String> {
        order_by_stickiness(list, last)
            .into_iter()
            .cloned()
            .collect()
    }

    /// With nothing remembered the configured order stands, which is the
    /// behaviour every existing deployment already has.
    #[test]
    fn without_a_remembered_url_the_configured_order_stands() {
        let list = urls(&["https://a", "https://b", "https://c"]);
        assert_eq!(ordered(&list, None), list);
    }

    /// The point: a CVM that moved to the second gateway during an outage stays
    /// there instead of snapping back the moment the first recovers. Each move
    /// rewrites the instance record from a different node's memory.
    #[test]
    fn the_last_accepting_url_is_tried_first() {
        let list = urls(&["https://a", "https://b", "https://c"]);
        assert_eq!(
            ordered(&list, Some("https://b")),
            urls(&["https://b", "https://a", "https://c"])
        );
    }

    /// A preference, not a pin: if the remembered one is down it costs one
    /// failed attempt and the rest follow in configured order.
    #[test]
    fn the_remaining_urls_keep_their_configured_order() {
        let list = urls(&["https://a", "https://b", "https://c", "https://d"]);
        assert_eq!(
            ordered(&list, Some("https://c")),
            urls(&["https://c", "https://a", "https://b", "https://d"])
        );
    }

    /// An operator removing a URL from the config must not resurrect it.
    #[test]
    fn a_remembered_url_no_longer_configured_is_ignored() {
        let list = urls(&["https://a", "https://b"]);
        assert_eq!(ordered(&list, Some("https://gone")), list);
    }

    #[test]
    fn every_url_is_tried_exactly_once() {
        let list = urls(&["https://a", "https://b", "https://c"]);
        for last in [
            None,
            Some("https://a"),
            Some("https://b"),
            Some("https://c"),
        ] {
            let mut seen = ordered(&list, last);
            assert_eq!(seen.len(), list.len(), "last={last:?}");
            seen.sort();
            let mut expected = list.clone();
            expected.sort();
            assert_eq!(seen, expected, "last={last:?}");
        }
    }

    /// The cache is what carries the preference across a refresh, so it has to
    /// survive the round trip -- and an older cache without the field must
    /// still load.
    #[test]
    fn the_remembered_url_round_trips_through_the_cache() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("gateway-cache.json");
        let mut store = key_store(u64::MAX);
        store.last_url = Some("https://b".into());
        store.save_to(&path).expect("save");
        let loaded = GatewayKeyStore::load_from(&path).expect("load");
        assert_eq!(loaded.last_url.as_deref(), Some("https://b"));

        let legacy = serde_json::to_value(key_store(u64::MAX))
            .map(|mut value| {
                value.as_object_mut().unwrap().remove("last_url");
                value
            })
            .expect("serialize");
        std::fs::write(&path, legacy.to_string()).expect("write");
        let loaded =
            GatewayKeyStore::load_from(&path).expect("a cache without the field must load");
        assert_eq!(loaded.last_url, None);
    }

    fn issued_certs(cert_not_after: u64) -> IssuedClientCerts {
        IssuedClientCerts {
            client_cert: "renewed-cert".into(),
            client_cert_with_quote: "renewed-cert-with-quote".into(),
            client_key: "renewed-key".into(),
            cert_not_after,
        }
    }

    /// A certificate renewal rebuilds the store from scratch. It must carry
    /// the WireGuard identity — the gateway maps this peer by its public
    /// key — and the registration preference, or every renewal would drift
    /// the CVM back onto the first configured URL.
    #[test]
    fn a_certificate_renewal_carries_the_wireguard_identity_and_the_preference() {
        let mut cached = key_store(0);
        cached.last_url = Some("https://b".into());
        let renewed = GatewayKeyStore::renewed(
            Some(cached),
            || panic!("a cached WireGuard identity must be reused, not regenerated"),
            issued_certs(u64::MAX),
        )
        .expect("renew");
        assert_eq!(renewed.wg_sk, "sentinel-wg-private");
        assert_eq!(renewed.wg_pk, "sentinel-wg-public");
        assert_eq!(renewed.last_url.as_deref(), Some("https://b"));
        assert_eq!(renewed.client_cert, "renewed-cert");
        assert_eq!(renewed.cert_not_after, u64::MAX);
    }

    /// A cold start has nothing to carry: fresh WireGuard identity, no
    /// preference.
    #[test]
    fn a_cold_start_generates_a_fresh_wireguard_identity_and_no_preference() {
        let renewed = GatewayKeyStore::renewed(
            None,
            || Ok(("fresh-wg-private".into(), "fresh-wg-public".into())),
            issued_certs(u64::MAX),
        )
        .expect("renew");
        assert_eq!(renewed.wg_sk, "fresh-wg-private");
        assert_eq!(renewed.wg_pk, "fresh-wg-public");
        assert_eq!(renewed.last_url, None);
        assert!(
            renewed.wg_psk.is_some(),
            "a fresh store has a preshared key"
        );
    }

    /// The gateway renders the key it stored on every node, so a renewal must
    /// keep sending the same one; a cache that predates the field gets one.
    #[test]
    fn a_certificate_renewal_keeps_the_preshared_key() {
        let cached = key_store(0);
        let psk = cached.wg_psk.clone();
        let renewed = GatewayKeyStore::renewed(
            Some(cached),
            || panic!("a cached WireGuard identity must be reused, not regenerated"),
            issued_certs(u64::MAX),
        )
        .expect("renew");
        assert_eq!(renewed.wg_psk, psk);

        let mut legacy = key_store(0);
        legacy.wg_psk = None;
        let renewed = GatewayKeyStore::renewed(
            Some(legacy),
            || panic!("a cached WireGuard identity must be reused, not regenerated"),
            issued_certs(u64::MAX),
        )
        .expect("renew");
        assert!(renewed.wg_psk.is_some());
    }

    fn wg_info(use_preshared_key: bool) -> WireGuardConfig {
        WireGuardConfig {
            client_ip: "10.4.0.2".into(),
            servers: vec![
                WireGuardPeer {
                    pk: "yZccXHB08kzYxfvKq/OXUiGSOwpSTrvZuQ05XmxA5wI=".into(),
                    ip: "10.4.0.1/16".into(),
                    endpoint: "gw1.test:51820".into(),
                },
                WireGuardPeer {
                    pk: "un2Su94T3QglHE4DiL4ZrZ2iCIDhZlF2cS71h1pXUlo=".into(),
                    ip: "10.4.0.3".into(),
                    endpoint: "gw2.test:51820".into(),
                },
            ],
            use_preshared_key,
        }
    }

    /// Set on every gateway peer exactly when the gateway stored it: one side
    /// with a key and the other without fails every handshake.
    #[test]
    fn the_preshared_key_is_set_only_when_the_gateway_uses_it() {
        let store = key_store(0);
        let psk = format!(
            "PresharedKey = {}\n",
            store.wg_psk.as_ref().unwrap().to_base64()
        );

        let with = render_wireguard_config(&store, 9182, wg_info(true)).unwrap();
        assert_eq!(with.matches(&psk).count(), 2, "{with}");
        assert_eq!(with.matches("[Peer]").count(), 2, "{with}");

        let without = render_wireguard_config(&store, 9182, wg_info(false)).unwrap();
        assert!(!without.contains("PresharedKey"), "{without}");
        assert_eq!(without, with.replace(&psk, ""));

        let mut no_key = key_store(0);
        no_key.wg_psk = None;
        assert!(render_wireguard_config(&no_key, 9182, wg_info(true)).is_err());
        assert!(render_wireguard_config(&no_key, 9182, wg_info(false)).is_ok());
    }

    /// The sequence a refresh tick runs for the default cluster when the
    /// certificate expires: rebuild the store, save it over the cache, then
    /// read the preference back for the registration round. The rebuilt store
    /// is what gets written, so it must already carry the preference — this
    /// is exactly the sequence that used to lose it.
    #[test]
    fn the_preference_survives_the_renewal_that_rewrites_the_cache() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("gateway-cache.json");
        let mut cached = key_store(0); // expired certificate forces the rebuild
        cached.last_url = Some("https://b".into());
        cached.save_to(&path).expect("save");

        let renewed = GatewayKeyStore::renewed(
            GatewayKeyStore::load_from(&path),
            || panic!("a cached WireGuard identity must be reused, not regenerated"),
            issued_certs(u64::MAX),
        )
        .expect("renew");
        renewed.save_to(&path).expect("save renewed");

        let mut store = renewed;
        carry_cluster_preference(&mut store, &path, &urls(&["https://a", "https://b"]));
        assert_eq!(store.last_url.as_deref(), Some("https://b"));
    }

    /// An additional cluster's store is cloned from the primary's; the
    /// preference that counts is the one in the cluster's own cache.
    #[test]
    fn an_additional_cluster_does_not_inherit_the_primary_preference() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("gateway-cache-second.json");
        let mut cluster_cache = key_store(u64::MAX);
        cluster_cache.last_url = Some("https://b".into());
        cluster_cache.save_to(&path).expect("save");

        let mut store = key_store(u64::MAX);
        store.last_url = Some("https://primary".into());
        carry_cluster_preference(&mut store, &path, &urls(&["https://a", "https://b"]));
        assert_eq!(store.last_url.as_deref(), Some("https://b"));
    }

    /// No cache on disk means no preference, whatever the resolved store
    /// happened to carry.
    #[test]
    fn a_missing_cluster_cache_clears_the_carried_preference() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("absent.json");
        let mut store = key_store(u64::MAX);
        store.last_url = Some("https://primary".into());
        carry_cluster_preference(&mut store, &path, &urls(&["https://primary"]));
        assert_eq!(store.last_url, None);
    }

    /// An operator removing a URL from the config must not see the cache
    /// resurrect it.
    #[test]
    fn the_carry_drops_a_url_removed_from_the_config() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("gateway-cache.json");
        let mut cached = key_store(u64::MAX);
        cached.last_url = Some("https://gone".into());
        cached.save_to(&path).expect("save");

        let mut store = key_store(u64::MAX);
        carry_cluster_preference(&mut store, &path, &urls(&["https://a"]));
        assert_eq!(store.last_url, None);
    }

    /// Only an acceptance updates the preference: a round where every URL
    /// failed says nothing about where the instance record lives, and
    /// clearing on it would erase the fleet's spread in one bad tick.
    #[test]
    fn a_round_where_every_url_failed_keeps_the_preference() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("gateway-cache.json");
        let mut store = key_store(u64::MAX);
        store.last_url = Some("https://b".into());
        store.save_to(&path).expect("save");

        record_accepting_url("default", &mut store, &path, None);
        assert_eq!(store.last_url.as_deref(), Some("https://b"));
        let on_disk = GatewayKeyStore::load_from(&path).expect("load");
        assert_eq!(on_disk.last_url.as_deref(), Some("https://b"));
    }

    /// An acceptance by a different node is recorded in memory and on disk.
    #[test]
    fn an_acceptance_moves_and_persists_the_preference() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("gateway-cache.json");
        let mut store = key_store(u64::MAX);
        store.last_url = Some("https://a".into());

        record_accepting_url("default", &mut store, &path, Some("https://c".into()));
        assert_eq!(store.last_url.as_deref(), Some("https://c"));
        let on_disk = GatewayKeyStore::load_from(&path).expect("load");
        assert_eq!(on_disk.last_url.as_deref(), Some("https://c"));
    }

    /// The first acceptance of a boot is recorded too — that is what the
    /// next refresh's ordering is built from.
    #[test]
    fn the_first_acceptance_is_recorded() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("gateway-cache.json");
        let mut store = key_store(u64::MAX);

        record_accepting_url("default", &mut store, &path, Some("https://a".into()));
        assert_eq!(store.last_url.as_deref(), Some("https://a"));
        let on_disk = GatewayKeyStore::load_from(&path).expect("load");
        assert_eq!(on_disk.last_url.as_deref(), Some("https://a"));
    }

    /// Re-acceptance by the remembered node changes nothing, so nothing is
    /// written.
    #[test]
    fn re_acceptance_by_the_same_url_does_not_rewrite_the_cache() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("gateway-cache.json");
        let mut store = key_store(u64::MAX);
        store.last_url = Some("https://c".into());

        record_accepting_url("default", &mut store, &path, Some("https://c".into()));
        assert_eq!(store.last_url.as_deref(), Some("https://c"));
        assert!(
            !path.exists(),
            "an unchanged preference must not be written"
        );
    }

    #[test]
    fn gateway_rpc_urls_are_normalized_once() {
        assert_eq!(
            gateway_rpc_url("https://gateway.test"),
            "https://gateway.test/prpc"
        );
        assert_eq!(
            gateway_rpc_url("https://gateway.test/"),
            "https://gateway.test/prpc"
        );
        assert_eq!(
            gateway_rpc_url("https://gateway.test/prpc"),
            "https://gateway.test/prpc"
        );
        assert_eq!(
            gateway_rpc_url("https://gateway.test/prpc/"),
            "https://gateway.test/prpc"
        );
    }

    #[test]
    fn gateway_app_ids_accept_a_list() {
        let (a, b) = ("aa".repeat(20), "BB".repeat(20));
        assert_eq!(
            gateway_app_ids(&format!("0x{a}, {b}")).unwrap(),
            Some(vec![vec![0xaa; 20], vec![0xbb; 20]])
        );
        assert_eq!(gateway_app_ids("any").unwrap(), None);
    }

    #[test]
    fn gateway_app_ids_reject_a_value_without_a_valid_id() {
        // A mistyped character splits the id into fragments that may still be hex.
        let mistyped = format!("0x{}g{}", "a".repeat(10), "a".repeat(29));
        for value in ["", &"a".repeat(39), &mistyped] {
            assert!(gateway_app_ids(value).is_err(), "{value:?}");
        }
    }

    #[test]
    fn key_store_round_trip_is_private_and_stable() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("gateway-cache.json");
        let original = key_store(10_000);
        original.save_to(&path).unwrap();
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let loaded = GatewayKeyStore::load_from(&path).unwrap();
        assert_eq!(loaded.wg_sk, original.wg_sk);
        assert_eq!(loaded.wg_pk, original.wg_pk);
        assert_eq!(loaded.wg_psk, original.wg_psk);
        assert_eq!(loaded.client_key, original.client_key);
    }

    #[test]
    fn malformed_replacement_does_not_overwrite_working_cache() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("gateway-cache.json");
        let original = key_store(10_000);
        original.save_to(&path).unwrap();
        let before = std::fs::read(&path).unwrap();
        let invalid_target = directory.path().join("missing-parent/cache.json");
        assert!(key_store(20_000).save_to(&invalid_target).is_ok());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        std::fs::write(&path, b"not-json").unwrap();
        assert!(GatewayKeyStore::load_from(&path).is_none());
    }

    #[test]
    fn certificate_refresh_boundary_is_strict_and_overflow_safe() {
        assert!(key_store(1_601).is_cert_valid_at(1_000));
        assert!(!key_store(1_600).is_cert_valid_at(1_000));
        assert!(!key_store(u64::MAX).is_cert_valid_at(u64::MAX));
    }

    #[test]
    fn wireguard_endpoint_hosts_support_dns_ipv4_and_ipv6() {
        let config = r#"
Endpoint = gateway.example.com:51820
Endpoint = 192.0.2.1:51821
Endpoint = [2001:db8::1]:51822
"#;
        assert_eq!(
            wireguard_endpoint_hosts(config).unwrap(),
            ["gateway.example.com", "192.0.2.1", "2001:db8::1"]
        );
        assert!(wireguard_endpoint_hosts("Endpoint = missing-port").is_err());
    }

    #[test]
    fn wireguard_endpoints_are_admitted_in_every_family_they_can_have() {
        let config = "Endpoint = 192.0.2.1:51821\nEndpoint = [2001:db8::1]:51822\nEndpoint = gateway.example.com:51823\n";
        let filters: Vec<_> = wireguard_endpoint_hosts(config)
            .unwrap()
            .iter()
            .map(|host| wireguard_endpoint_filters(host))
            .collect();
        assert_eq!(
            filters,
            [
                &["iptables"][..],
                &["ip6tables"],
                &["iptables", "ip6tables"],
            ]
        );
    }

    #[test]
    fn wireguard_fields_reject_config_syntax() {
        for endpoint in [
            "gateway.example.com:51820",
            "192.0.2.1:51821",
            "[2001:db8::1]:51822",
        ] {
            assert_eq!(validate_wg_endpoint(endpoint).unwrap(), endpoint);
        }
        for endpoint in [
            "",
            "192.0.2.1",
            "192.0.2.1:99999",
            "0.0.0.0/0:1",
            "192.0.2.1:51820\n[Interface]\nPostUp = id",
            "gateway\nPostUp:51820",
            "[not-v6]:51820",
        ] {
            assert!(validate_wg_endpoint(endpoint).is_err(), "{endpoint:?}");
        }

        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        assert_eq!(parse_wg_public_key(key).unwrap(), key);
        assert!(parse_wg_public_key(&format!("{key}\nPostUp = id")).is_err());
        assert!(parse_wg_public_key("AAAA").is_err());

        assert!(parse_wg_ip("10.0.0.2").is_ok());
        assert!(parse_wg_ip("10.0.0.2/32\n[Interface]").is_err());
    }
}

#[cfg(test)]
mod sealed_env_file_tests {
    use super::*;

    fn stage(args: &SetupArgs, sealed_env: Option<Vec<u8>>, encrypted_env: Vec<u8>) -> Stage1<'_> {
        Stage1 {
            args,
            vmm: HostApi::default(),
            shared: HostShared {
                dir: HostShareDir::new(&args.work_dir),
                sys_config: serde_json::from_value(serde_json::json!({"vm_config": ""})).unwrap(),
                app_compose: serde_json::from_value(serde_json::json!({
                    "manifest_version": "2", "name": "sealed-test", "runner": "docker-compose"
                }))
                .unwrap(),
                instance_info: InstanceInfo::default(),
                sealed_env,
                encrypted_env,
            },
            keys: AppKeys {
                disk_crypt_key: vec![],
                env_crypt_key: vec![9; 32],
                sealed_env_key: vec![7; 32],
                k256_key: vec![],
                k256_signature: vec![],
                gateway_app_id: String::new(),
                ca_cert: String::new(),
                key_provider: KeyProvider::Kms {
                    app_epoch: 0,
                    url: "http://127.0.0.1:1".into(),
                    pubkey: vec![],
                    root_epoch: 3,
                },
            },
        }
    }

    #[tokio::test]
    async fn guest_preserves_env_at_the_current_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let args = SetupArgs {
            work_dir: dir.path().into(),
            device: "unused".into(),
            mount_point: "unused".into(),
        };
        let plaintext = br#"{"env":[{"key":"MESSAGE","value":"test"}]}"#;
        let sealed = seal_env(&[7; 32], 3, plaintext).unwrap();
        let current = stage(&args, Some(sealed), b"invalid legacy".to_vec());
        let (opened, update) = current.decrypt_env().await.unwrap();
        assert_eq!(opened, plaintext);
        assert!(update.is_empty());

        let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([9; 32]));
        let legacy = crate::crypto::dh_encrypt(public.to_bytes(), plaintext).unwrap();
        let old = stage(&args, None, legacy.clone());
        let (opened, update) = old.decrypt_env().await.unwrap();
        assert_eq!(opened, plaintext);
        assert!(update.is_empty());
        let mut without_sealed_key = stage(&args, None, legacy.clone());
        without_sealed_key.keys.sealed_env_key.clear();
        let (opened, update) = without_sealed_key.decrypt_env().await.unwrap();
        assert_eq!(opened, plaintext);
        assert!(update.is_empty());

        for invalid in [
            Vec::new(),
            b"invalid JSON".to_vec(),
            br#"{"version":2,"root_epoch":3,"enc":"","ciphertext":""}"#.to_vec(),
        ] {
            assert!(stage(&args, Some(invalid), legacy.clone())
                .decrypt_env()
                .await
                .is_err());
        }
        let future = seal_env(&[7; 32], 4, plaintext).unwrap();
        assert!(stage(&args, Some(future), legacy)
            .decrypt_env()
            .await
            .unwrap_err()
            .to_string()
            .contains("exceeds current"));
    }

    /// Run `close_env_window` against `answers`, returning its result and how
    /// often the host was asked.
    async fn close_with(answers: Vec<Result<()>>) -> (Result<()>, usize) {
        let mut answers = answers.into_iter();
        let mut calls = 0;
        let result = close_env_window(
            || {
                calls += 1;
                std::future::ready(answers.next().unwrap())
            },
            &[Duration::ZERO; 2],
        )
        .await;
        (result, calls)
    }

    #[tokio::test]
    async fn applications_start_only_once_the_env_window_is_closed() {
        let (result, calls) = close_with(vec![Ok(())]).await;
        result.unwrap();
        assert_eq!(calls, 1);
        // A lost answer is retried.
        let (result, calls) = close_with(vec![Err(anyhow!("connection reset")), Ok(())]).await;
        result.unwrap();
        assert_eq!(calls, 2);
        // No answer within the retries fails the boot.
        let (result, calls) = close_with(vec![
            Err(anyhow!("timed out")),
            Err(anyhow!("timed out")),
            Err(anyhow!("connection refused")),
        ])
        .await;
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.contains("refusing to start applications"), "{err}");
        assert!(err.contains("connection refused"), "{err}");
        assert_eq!(calls, 3);
    }

    #[tokio::test]
    async fn legacy_env_migration_skips_denied_intermediate_epochs() {
        let secret = x25519_dalek::StaticSecret::from([8; 32]);
        let public = x25519_dalek::PublicKey::from(&secret);
        let plaintext = br#"{"env":[{"key":"SECRET","value":"synthetic"}]}"#;
        let encrypted = crate::crypto::dh_encrypt(public.to_bytes(), plaintext).unwrap();
        let mut requested = Vec::new();
        let decrypted = decrypt_historical_env(&encrypted, (0..2).rev(), |epoch| {
            requested.push(epoch);
            std::future::ready(if epoch == 0 {
                Ok(secret.to_bytes().to_vec())
            } else {
                Err(anyhow::anyhow!("authorization denied"))
            })
        })
        .await
        .unwrap();
        assert_eq!(requested, [1, 0]);
        assert_eq!(decrypted, plaintext);
        assert!(
            decrypt_historical_env(&encrypted, (0..2).rev(), |_| async { bail!("denied") })
                .await
                .is_err()
        );
        assert!(
            decrypt_historical_env(&encrypted, (0..2).rev(), |_| async { Ok(vec![3; 32]) })
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn sealed_env_at_the_current_epochs_opens_and_binds_both_epochs() {
        let dir = tempfile::tempdir().unwrap();
        let args = SetupArgs {
            work_dir: dir.path().into(),
            device: "unused".into(),
            mount_point: "unused".into(),
        };
        let plaintext = br#"{"env":[{"key":"VALUE","value":"epoch-test"}]}"#;
        let sealed = seal_env_at_epochs(&[7; 32], 3, 2, plaintext).unwrap();
        let mut current = stage(&args, Some(sealed.clone()), vec![]);
        if let KeyProvider::Kms { app_epoch, .. } = &mut current.keys.key_provider {
            *app_epoch = 2;
        }
        let (opened, update) = current.decrypt_env().await.unwrap();
        assert_eq!(opened, plaintext);
        assert!(update.is_empty());
        let mut tampered: Value = serde_json::from_slice(&sealed).unwrap();
        tampered["version"] = 2.into();
        current.shared.sealed_env = Some(serde_json::to_vec(&tampered).unwrap());
        let err = current.decrypt_env().await.unwrap_err();
        assert!(
            err.to_string().contains("unsupported sealed env version"),
            "{err}"
        );
        let envelope: SealedEnv = serde_json::from_slice(&sealed).unwrap();
        assert_eq!(envelope.version, 1);
        let payload = [envelope.enc.clone(), envelope.ciphertext.clone()].concat();
        assert!(crate::crypto::sealed_env_decrypt(
            &[7; 32],
            &sealed_env_info_at_epochs(3, 1),
            &payload
        )
        .is_err());
        assert!(crate::crypto::sealed_env_decrypt(
            &[7; 32],
            &sealed_env_info_at_epochs(2, 2),
            &payload
        )
        .is_err());
    }

    #[test]
    fn sealed_file_selection_ignores_legacy_but_rejects_links() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(SYS_CONFIG), br#"{"vm_config":""}"#).unwrap();
        fs::write(
            dir.path().join(APP_COMPOSE),
            br#"{"manifest_version":"2","name":"test","runner":"docker-compose"}"#,
        )
        .unwrap();
        let sealed_path = dir.path().join(SEALED_ENV);
        fs::write(&sealed_path, b"sealed bytes").unwrap();
        fs::create_dir(dir.path().join(ENCRYPTED_ENV)).unwrap();
        let shared = HostShared::load(dir.path()).unwrap();
        assert_eq!(shared.sealed_env.unwrap(), b"sealed bytes");
        assert!(shared.encrypted_env.is_empty());
        fs::remove_file(&sealed_path).unwrap();
        std::os::unix::fs::symlink("missing-target", &sealed_path).unwrap();
        assert!(env_file_exists(&sealed_path).is_err());
        assert!(HostShared::load(dir.path()).is_err());
    }

    #[test]
    fn instance_info_is_missing_only_if_there_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let (share, copy) = (dir.path().join("share"), dir.path().join("copy"));
        fs::create_dir(&share).unwrap();
        fs::write(share.join(SYS_CONFIG), br#"{"vm_config":""}"#).unwrap();
        fs::write(
            share.join(APP_COMPOSE),
            br#"{"manifest_version":"2","name":"test","runner":"docker-compose"}"#,
        )
        .unwrap();
        HostShared::copy_files(&share, &copy).unwrap();
        let first_boot = HostShared::load(copy.as_path()).unwrap();
        assert!(first_boot.instance_info.instance_id_seed.is_empty());

        // stat fails on a link to itself, with another error than "not found".
        std::os::unix::fs::symlink(INSTANCE_INFO, share.join(INSTANCE_INFO)).unwrap();
        assert!(HostShared::copy_files(&share, &copy).is_err());
        std::os::unix::fs::symlink(INSTANCE_INFO, copy.join(INSTANCE_INFO)).unwrap();
        assert!(HostShared::load(copy.as_path()).is_err());
    }

    #[test]
    fn missing_empty_and_unreadable_env_are_distinct() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SEALED_ENV);
        assert_eq!(read_optional_env(&path).unwrap(), None);
        fs::write(&path, []).unwrap();
        assert_eq!(read_optional_env(&path).unwrap(), Some(Vec::new()));
        assert!(
            serde_json::from_slice::<SealedEnv>(&read_optional_env(&path).unwrap().unwrap())
                .is_err()
        );
        assert!(read_optional_env(dir.path()).is_err());
    }
}

#[cfg(test)]
mod register_cvm_tests {
    use super::*;
    use ra_tls::test_pki::{TestCa, TestCert};
    use rustls::{
        crypto::{aws_lc_rs, CryptoProvider},
        NamedGroup,
    };
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};
    use tokio_rustls::TlsAcceptor;

    const APP_ID: [u8; 20] = [0xaa; 20];

    async fn serve(
        acceptor: TlsAcceptor,
        stream: TcpStream,
        seen: UnboundedSender<(NamedGroup, String)>,
    ) {
        let mut stream = acceptor.accept(stream).await.unwrap();
        let group = stream.get_ref().1.negotiated_key_exchange_group().unwrap();
        let mut request = Vec::new();
        while stream.read_buf(&mut request).await.is_ok_and(|n| n > 0) {
            let text = String::from_utf8_lossy(&request);
            let Some((head, body)) = text.split_once("\r\n\r\n") else {
                continue;
            };
            let Ok(body) = serde_json::from_str::<serde_json::Value>(body) else {
                continue;
            };
            if head.contains("RegisterCvm") {
                let psk = body["wg_preshared_key"].as_str().unwrap().to_string();
                seen.send((group.name(), psk)).unwrap();
            }
            request.clear();
            let body = r#"{"error":"no attestation provided"}"#;
            let response = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        }
    }

    /// Register with a gateway using `provider` that refuses as one from before
    /// 0.5.6 does, so that the retry runs too. With `forge_alert`, someone on
    /// the path answers the first connection with a handshake failure. Returns
    /// the key exchange and the pre-shared key of each `RegisterCvm`.
    async fn register(provider: CryptoProvider, forge_alert: bool) -> Vec<(NamedGroup, String)> {
        let ca = TestCa::new().unwrap();
        let leaf = TestCert::new("localhost")
            .alt_name("127.0.0.1")
            .server_auth(true)
            .app_id(&APP_ID)
            .signed_by(&ca)
            .unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(leaf.key_der());
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf.cert_der().into()], key.into())
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let (seen, mut registrations) = unbounded_channel();
        let server = tokio::spawn(async move {
            if forge_alert {
                let (mut stream, _) = listener.accept().await.unwrap();
                stream.read_buf(&mut Vec::new()).await.unwrap();
                let alert = [0x15, 3, 3, 0, 2, 2, 40];
                stream.write_all(&alert).await.unwrap();
            }
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                tokio::spawn(serve(acceptor.clone(), stream, seen.clone()));
            }
        });

        let shared = HostShared {
            dir: HostShareDir::new("/nonexistent"),
            sys_config: serde_json::from_value(serde_json::json!({"vm_config": ""})).unwrap(),
            app_compose: serde_json::from_value(serde_json::json!({
                "manifest_version": "2", "name": "test", "runner": "docker-compose"
            }))
            .unwrap(),
            instance_info: InstanceInfo::default(),
            sealed_env: None,
            encrypted_env: vec![],
        };
        let keys = AppKeys {
            disk_crypt_key: vec![],
            env_crypt_key: vec![],
            sealed_env_key: vec![],
            k256_key: vec![],
            k256_signature: vec![],
            gateway_app_id: String::new(),
            ca_cert: ca.cert_pem(),
            key_provider: KeyProvider::None { key: String::new() },
        };
        let client = TestCert::new("client").signed_by(&ca).unwrap();
        let key_store = GatewayKeyStore {
            client_cert: client.cert_pem(),
            client_cert_with_quote: client.cert_pem(),
            client_key: client.key_pem(),
            cert_not_after: 0,
            wg_sk: String::new(),
            wg_pk: String::new(),
            wg_psk: Some(WgPresharedKey::from_bytes(&[0x5a; 32]).unwrap()),
            last_url: None,
        };
        GatewayContext::new(&shared, &keys)
            .register_cvm(&url, &key_store, &hex::encode(APP_ID))
            .await
            .unwrap_err();
        server.abort();
        let mut seen = Vec::new();
        while let Some(registration) = registrations.recv().await {
            seen.push(registration);
        }
        seen
    }

    #[tokio::test]
    async fn the_preshared_key_is_sent_only_over_post_quantum_tls() {
        let hybrid = NamedGroup::X25519MLKEM768;
        let sent = (hybrid, "5a".repeat(32));
        assert_eq!(
            register(aws_lc_rs::default_provider(), false).await,
            [sent.clone(), sent]
        );
        // Gateways up to 0.6.7 use ring, which has no ML-KEM.
        #[allow(deprecated)]
        let ring = rustls::crypto::ring::default_provider();
        let classical = |(group, psk): &(NamedGroup, String)| *group != hybrid && psk.is_empty();
        let seen = register(ring, false).await;
        assert!(seen.len() == 2 && seen.iter().all(classical), "{seen:?}");
    }

    /// An alert before the handshake completes is not authenticated, so it must
    /// not make the CVM register without its key.
    #[tokio::test]
    async fn a_forged_handshake_failure_does_not_drop_the_preshared_key() {
        assert_eq!(register(aws_lc_rs::default_provider(), true).await, []);
    }
}
