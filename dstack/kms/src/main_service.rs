// SPDX-FileCopyrightText: © 2024-2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, Context, Result};
use dstack_kms_rpc::{
    kms_server::{KmsRpc, KmsServer},
    AppId, AppKeyResponse, BootstrapResponse, GetAppKeyRequest, GetKmsKeyRequest, GetMetaResponse,
    GetTempCaCertResponse, KmsKeyResponse, KmsKeys, PublicKeyResponse, SealedEnvPubKeyRequest,
    SealedEnvPubKeyResponse, SignCertRequest, SignCertResponse,
};
use dstack_verifier::{CvmVerifier, VerificationDetails};
use fs_err as fs;
use k256::ecdsa::SigningKey;
use moka::future::Cache;
use p256::pkcs8::DecodePrivateKey;
use ra_rpc::{
    CallContext, ClientAttestation, ErrorExt, RemoteEndpoint, RpcCall, CODE_FORBIDDEN,
    CODE_UNAVAILABLE,
};
use ra_tls::{
    attestation::{resolve_vm_config, AttestationVerifier, TeeVariant, VerifiedAttestation},
    cert::{CaCert, CertRequest, CertSigningRequestV1, CertSigningRequestV2, Csr},
    kdf,
    rcgen::KeyPair,
};
use scale::Decode;
use tracing::{info, warn};
use upgrade_authority::{
    build_boot_info, ensure_app_id_len, local_kms_boot_info, AuthorizationResult, BootInfo,
    GetInfoResponse, Operation, RootEpochRegistry,
};

use crate::{
    config::{KmsConfig, RootKeyPaths},
    crypto::{
        app_epoch_context, derive_k256_key, sealed_env_xwing_public_key, sign_app_k256_key,
        sign_message, sign_message_with_timestamp, RootSeed,
    },
};

pub(crate) mod amd_attest;
pub(crate) mod upgrade_authority;

/// How long short-lived auth API lookups (`GET /`, app epoch,
/// self-authorization) are reused.
///
/// Concurrent callers share one in-flight request per key. App authorization
/// is never cached.
const AUTH_API_CACHE_TTL: Duration = Duration::from_secs(1);

/// How often GetMeta's background refresh hits the auth API.
const AUTH_INFO_REFRESH: Duration = Duration::from_secs(8 * 60);

/// How soon GetMeta's background refresh retries after a failed refresh.
const AUTH_INFO_FAILURE_RETRY: Duration = Duration::from_secs(30);

/// GetMeta refuses a snapshot older than this, even if the auth API is down.
const AUTH_INFO_MAX_STALE: Duration = Duration::from_secs(30 * 60);

/// Apps whose epoch is cached at once. Floods of random app IDs still reach the
/// auth API; limit them per source in a proxy in front of the KMS.
const APP_EPOCH_CACHE_CAPACITY: u64 = 10_000;

/// Successful `GetAppEnvEncryptPubKey` responses, keyed by served root epoch
/// and app ID. The pubkey is derived from the root CA and app ID, so it is
/// safe to cache. 10 minutes bounds how long an app that switches to
/// epoch-aware still gets the legacy key, without another live chain read.
const ENV_ENCRYPT_PUBKEY_CACHE_TTL: Duration = Duration::from_secs(10 * 60);
const ENV_ENCRYPT_PUBKEY_CACHE_CAPACITY: u64 = 10_000;

/// How long this KMS's own verified boot info is reused.
///
/// Its measurements do not change while the KMS runs, but the TCB status and advisories do when
/// the platform's collateral is updated. Self checks judge the cached copy, so a change to this
/// KMS's TCB status takes effect up to this long later. Callers' attestations are verified on
/// every request and are not affected.
const SELF_BOOT_INFO_TTL: Duration = Duration::from_secs(60 * 60);

#[derive(Clone)]
pub struct KmsState {
    inner: Arc<KmsStateInner>,
}

impl std::ops::Deref for KmsState {
    type Target = KmsStateInner;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

/// The root key pair of one epoch.
struct RootKeys {
    ca: CaCert,
    k256: SigningKey,
    /// The seed of a key format v2 epoch; `None` for v1.
    seed: Option<RootSeed>,
    /// Evidence produced when the keys were generated; empty if there is none.
    attestation: Vec<u8>,
}

impl RootKeys {
    fn load(paths: &RootKeyPaths) -> Result<Self> {
        let RootSecret { ca_key, k256, seed } = RootSecret::load(paths)?;
        let pem_cert =
            fs::read_to_string(&paths.ca_cert).context("failed to read root CA certificate")?;
        let ca = CaCert::new(pem_cert, ca_key.serialize_pem())
            .context("failed to load root CA certificate")?;
        let attestation = read_root_attestation(paths)?;
        Ok(Self {
            ca,
            k256,
            seed,
            attestation,
        })
    }
}

/// The private root keys of one epoch, as stored.
pub(crate) struct RootSecret {
    pub ca_key: KeyPair,
    pub k256: SigningKey,
    /// Key format v2 stores only the seed both keys derive from.
    pub seed: Option<RootSeed>,
}

impl RootSecret {
    pub(crate) fn from_seed(seed: RootSeed) -> Result<Self> {
        Ok(Self {
            ca_key: seed.ca_key()?,
            k256: seed.k256_key()?,
            seed: Some(seed),
        })
    }

    pub(crate) fn load(paths: &RootKeyPaths) -> Result<Self> {
        match fs::read(&paths.seed) {
            Ok(seed) => return Self::from_seed(RootSeed::from_slice(&seed)?),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err).context("failed to read root seed"),
        }
        let ca_key = KeyPair::from_pem(&fs::read_to_string(&paths.ca_key)?)
            .context("failed to parse root CA key")?;
        let k256 = SigningKey::from_slice(&fs::read(&paths.k256_key)?)
            .context("failed to parse root k256 key")?;
        Ok(Self {
            ca_key,
            k256,
            seed: None,
        })
    }
}

/// The root keys of epochs 0..=latest this KMS holds, and their chain hashes.
pub(crate) struct Keyring {
    roots: Vec<RootKeys>,
    chain_hashes: Vec<[u8; 32]>,
}

impl Keyring {
    pub(crate) fn load(config: &KmsConfig) -> Result<Self> {
        let latest = read_root_epoch(config)?;
        let roots = (0..=latest)
            .map(|epoch| {
                RootKeys::load(&config.root_key_paths(epoch))
                    .with_context(|| format!("failed to load root keys of epoch {epoch}"))
            })
            .collect::<Result<Vec<_>>>()?;
        let chain_hashes = root_chain_hashes(roots.iter().map(|root| (&root.ca.key, &root.k256)));
        Ok(Self {
            roots,
            chain_hashes,
        })
    }

    /// Never empty: [`Self::load`] reads epochs `0..=latest`.
    pub(crate) fn latest(&self) -> u32 {
        self.roots.len() as u32 - 1
    }

    pub(crate) fn servable_epoch(&self, registry: RootEpochRegistry) -> Result<u32> {
        servable_epoch(&self.chain_hashes, registry)
    }
}

/// Chain hashes of the root keys of epochs 0, 1, ...
pub(crate) fn root_chain_hashes<'a>(
    roots: impl Iterator<Item = (&'a KeyPair, &'a SigningKey)>,
) -> Vec<[u8; 32]> {
    let pubkeys: Vec<_> = roots
        .map(|(ca, k256)| {
            (
                ca.public_key_der(),
                k256.verifying_key().to_sec1_bytes().to_vec(),
            )
        })
        .collect();
    dstack_types::root_epoch::chain_hashes(pubkeys.iter().map(|(ca, k256)| (&ca[..], &k256[..])))
}

/// The epoch a keyring with `chain_hashes` serves under `registry`: the
/// current epoch, which the keyring must hold with a matching chain hash. A
/// keyring nobody registered is servable only at epoch 0, as before root
/// epochs existed.
pub(crate) fn servable_epoch(
    chain_hashes: &[[u8; 32]],
    registry: RootEpochRegistry,
) -> Result<u32> {
    let latest = u32::try_from(chain_hashes.len())
        .ok()
        .and_then(|len| len.checked_sub(1))
        .context("the keyring holds no root epoch")?;
    let current = match registry {
        RootEpochRegistry::Unchecked => return Ok(latest),
        RootEpochRegistry::Empty if latest == 0 => return Ok(0),
        RootEpochRegistry::Empty => {
            bail!("the keyring holds root epoch {latest}, but no root epoch is registered")
        }
        RootEpochRegistry::Current(current) => current,
    };
    match chain_hashes.get(current.epoch as usize) {
        Some(hash) if *hash == current.chain_hash => Ok(current.epoch),
        Some(_) => bail!(
            "the root keys up to epoch {} are not the registered ones",
            current.epoch
        ),
        None => bail!(
            "root epoch {} is current, but the keyring holds only up to {latest}",
            current.epoch
        ),
    }
}

pub struct KmsStateInner {
    config: KmsConfig,
    keyring: Keyring,
    temp_ca: CaCert,
    /// The CA of the running TLS listener, independent of key selection.
    rpc_ca_pubkey: Vec<u8>,
    restart: tokio::sync::Notify,
    verifier: CvmVerifier,
    attestation_verifier: Arc<AttestationVerifier>,
    self_boot_info: Cache<(), BootInfo>,
    self_allowed: Cache<Operation, AuthorizationResult>,
    /// Last successful auth-API GetMeta payload, refreshed in the background.
    auth_info: tokio::sync::RwLock<Option<AuthInfoSnapshot>>,
    /// Single-flight live auth-API read (`AUTH_API_CACHE_TTL`), shared by
    /// startup, background refresh, epoch checks, and stale GetMeta fallback.
    auth_api_info: Cache<(), GetInfoResponse>,
    /// App epochs read for the unauthenticated env public key RPCs, so repeated
    /// requests for one app do not each reach the auth API.
    app_epochs: Cache<Vec<u8>, u32>,
    /// Successful legacy env encrypt pubkeys, keyed by app_id (scoped to the
    /// running TLS listener root). Timestamped `signature_v1` is signed on
    /// every serve, not stored.
    env_encrypt_pubkeys: Cache<Vec<u8>, CachedEnvEncryptPubKey>,
    metrics: KmsMetrics,
}

/// Epoch-stable material for `GetAppEnvEncryptPubKey`. `signature_v1` is not
/// stored: JS/Python/Go verifiers reject timestamps older than 300s.
#[derive(Clone)]
struct CachedEnvEncryptPubKey {
    public_key: Vec<u8>,
    signature: Vec<u8>,
}

#[derive(Clone)]
struct AuthInfoSnapshot {
    info: GetInfoResponse,
    loaded_at: Instant,
}

#[derive(Default)]
pub(crate) struct KmsMetrics {
    attestation_requests_total: AtomicU64,
    attestation_failures_total: AtomicU64,
    key_releases_total: [AtomicU64; KeyRelease::ALL.len()],
    cache_hits_total: AtomicU64,
    cache_misses_total: AtomicU64,
}

/// A listener and operation that hands out key material.
#[derive(Debug, Clone, Copy)]
pub(crate) enum KeyRelease {
    RpcHandover,
    AdminHandover,
    AppKey,
    AppCert,
}

impl KeyRelease {
    const ALL: [Self; 4] = [
        Self::RpcHandover,
        Self::AdminHandover,
        Self::AppKey,
        Self::AppCert,
    ];

    /// The listener and operation labels.
    fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::RpcHandover => ("rpc", "kms_export_keys"),
            Self::AdminHandover => ("admin", "kms_export_keys"),
            Self::AppKey => ("rpc", "app_get_key"),
            Self::AppCert => ("rpc", "app_get_cert"),
        }
    }
}

impl KmsMetrics {
    pub(crate) fn record_attestation_request(&self, failed: bool) {
        self.attestation_requests_total
            .fetch_add(1, Ordering::Relaxed);
        if failed {
            self.attestation_failures_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn record_key_release(&self, release: KeyRelease) {
        self.key_releases_total[release as usize].fetch_add(1, Ordering::Relaxed);
    }

    fn record_cache_lookup(&self, hit: bool) {
        if hit {
            self.cache_hits_total.fetch_add(1, Ordering::Relaxed);
        } else {
            self.cache_misses_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn render_prometheus(&self) -> String {
        let attestation_requests_total = self.attestation_requests_total.load(Ordering::Relaxed);
        let attestation_failures_total = self.attestation_failures_total.load(Ordering::Relaxed);
        let mut key_releases = String::from(
            "# HELP dstack_kms_key_releases_total Total number of key material releases.\n\
             # TYPE dstack_kms_key_releases_total counter\n",
        );
        for release in KeyRelease::ALL {
            let count = self.key_releases_total[release as usize].load(Ordering::Relaxed);
            let (listener, operation) = release.labels();
            key_releases.push_str(&format!(
                "dstack_kms_key_releases_total{{listener=\"{listener}\",operation=\"{operation}\"}} {count}\n"
            ));
        }

        let cache_hits = self.cache_hits_total.load(Ordering::Relaxed);
        let cache_misses = self.cache_misses_total.load(Ordering::Relaxed);
        format!(
            "# HELP dstack_kms_attestation_requests_total Total number of KMS attestation requests.\n\
             # TYPE dstack_kms_attestation_requests_total counter\n\
             dstack_kms_attestation_requests_total {attestation_requests_total}\n\
             # HELP dstack_kms_attestation_failures_total Total number of failed KMS attestation requests.\n\
             # TYPE dstack_kms_attestation_failures_total counter\n\
             dstack_kms_attestation_failures_total {attestation_failures_total}\n\
             {key_releases}\
             # HELP dstack_kms_cache_lookups_total Total number of KMS cache lookups.\n\
             # TYPE dstack_kms_cache_lookups_total counter\n\
             dstack_kms_cache_lookups_total{{cache=\"env_encrypt_pubkey\",result=\"hit\"}} {cache_hits}\n\
             dstack_kms_cache_lookups_total{{cache=\"env_encrypt_pubkey\",result=\"miss\"}} {cache_misses}\n"
        )
    }
}

fn short_lived_cache<K, V>(capacity: u64) -> Cache<K, V>
where
    K: Eq + std::hash::Hash + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    Cache::builder()
        .max_capacity(capacity)
        .time_to_live(AUTH_API_CACHE_TTL)
        .build()
}

impl KmsState {
    /// clear cached image and measurement material for the given hashes. Used by
    /// the admin `ClearImageCache` RPC; authorization is enforced by the admin
    /// listener's HTTP authenticator, not here.
    pub(crate) fn clear_image_cache(&self, image_hash: &str, config_hash: &str) -> Result<()> {
        self.verifier.clear_cache(image_hash, config_hash)
    }

    pub fn new(config: KmsConfig, keyring: Keyring, rpc_ca_cert: String) -> Result<Self> {
        let (_, pem) = x509_parser::pem::parse_x509_pem(rpc_ca_cert.as_bytes())
            .context("invalid RPC CA certificate")?;
        let rpc_ca_pubkey = pem
            .parse_x509()
            .context("invalid RPC CA certificate")?
            .public_key()
            .raw
            .to_vec();
        let attestation_verifier = Arc::new(
            AttestationVerifier::load(&config.attestation)
                .context("failed to load attestation verifier")?,
        );
        let verifier = CvmVerifier::new(
            config.image.cache_dir.display().to_string(),
            config.image.download_url.clone(),
            config.image.download_timeout,
            attestation_verifier.clone(),
        );
        if !config.enforce_self_authorization {
            warn!(
                "self-authorization is disabled; trusted RPCs will not be gated by KMS self-attestation - do not use in production TEE deployments"
            );
        }
        Ok(Self {
            inner: Arc::new(KmsStateInner {
                temp_ca: crate::onboard_service::ensure_temp_ca(&config)?,
                config,
                keyring,
                rpc_ca_pubkey,
                restart: tokio::sync::Notify::new(),
                verifier,
                attestation_verifier,
                self_boot_info: Cache::builder()
                    .max_capacity(1)
                    .time_to_live(SELF_BOOT_INFO_TTL)
                    .build(),
                self_allowed: short_lived_cache(4),
                auth_info: tokio::sync::RwLock::new(None),
                auth_api_info: short_lived_cache(1),
                app_epochs: short_lived_cache(APP_EPOCH_CACHE_CAPACITY),
                env_encrypt_pubkeys: Cache::builder()
                    .max_capacity(ENV_ENCRYPT_PUBKEY_CACHE_CAPACITY)
                    .time_to_live(ENV_ENCRYPT_PUBKEY_CACHE_TTL)
                    .build(),
                metrics: KmsMetrics::default(),
            }),
        })
    }

    /// The current epoch of an app, cached for [`AUTH_API_CACHE_TTL`]. Failures
    /// are not cached.
    async fn app_epoch(&self, app_id: &[u8]) -> Result<u32> {
        self.app_epochs
            .try_get_with(app_id.to_vec(), self.config.auth_api.app_epoch(app_id))
            .await
            .map_err(ra_rpc::from_shared)
    }

    /// Legacy `signature` is epoch-stable. `signature_v1` is signed here so a
    /// 10-minute cache cannot serve a timestamp older than the 300s SDK limit.
    fn sign_env_pubkey_response(
        &self,
        root: &RootKeys,
        app_id: &[u8],
        cached: CachedEnvEncryptPubKey,
    ) -> Result<PublicKeyResponse> {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .context("System time before UNIX epoch")?
            .as_secs();
        let signature_v1 = sign_message_with_timestamp(
            &root.k256,
            b"dstack-env-encrypt-pubkey",
            app_id,
            timestamp,
            &cached.public_key,
        )
        .context("Failed to sign the public key with timestamp")?;
        Ok(PublicKeyResponse {
            public_key: cached.public_key,
            signature: cached.signature,
            timestamp,
            signature_v1,
        })
    }

    async fn build_app_env_encrypt_pub_key(
        &self,
        root: &RootKeys,
        app_id: &[u8],
    ) -> Result<CachedEnvEncryptPubKey> {
        let app_epoch = self.app_epoch(app_id).await?;
        if app_epoch != 0 {
            bail!("epoch-aware applications must use GetSealedEnvPubKey");
        }
        let secret = x25519_dalek::StaticSecret::from(derive_env_crypt_key(root, app_id, 0)?);
        let pubkey = x25519_dalek::PublicKey::from(&secret);
        let public_key = pubkey.to_bytes().to_vec();
        let signature = sign_message(
            &root.k256,
            b"dstack-env-encrypt-pubkey",
            app_id,
            &public_key,
        )
        .context("Failed to sign the public key")?;
        Ok(CachedEnvEncryptPubKey {
            public_key,
            signature,
        })
    }

    pub(crate) fn metrics(&self) -> &KmsMetrics {
        &self.inner.metrics
    }

    pub(crate) fn attestation_verifier(&self) -> Arc<AttestationVerifier> {
        self.inner.attestation_verifier.clone()
    }

    pub(crate) async fn seed_auth_info(&self, info: GetInfoResponse) {
        *self.auth_info.write().await = Some(AuthInfoSnapshot {
            info,
            loaded_at: Instant::now(),
        });
    }

    /// Single-flight live auth-API read; updates the GetMeta snapshot on success.
    async fn fetch_auth_info(&self) -> Result<GetInfoResponse> {
        self.auth_api_info
            .try_get_with((), async {
                let info = self.config.auth_api.get_info().await?;
                *self.auth_info.write().await = Some(AuthInfoSnapshot {
                    info: info.clone(),
                    loaded_at: Instant::now(),
                });
                Ok::<_, anyhow::Error>(info)
            })
            .await
            .map_err(ra_rpc::from_shared)
    }

    /// GetMeta path: serve a recent snapshot, refresh when stale, keep the last
    /// good copy while the auth API fails, refuse past [`AUTH_INFO_MAX_STALE`].
    async fn get_meta_auth_info(&self) -> Result<GetInfoResponse> {
        let snap = self.auth_info.read().await.clone();
        if let Some(snap) = snap {
            if snap.loaded_at.elapsed() < AUTH_INFO_MAX_STALE {
                return Ok(snap.info);
            }
            self.fetch_auth_info()
                .await
                .context("auth info is too stale to serve")
        } else {
            self.fetch_auth_info().await
        }
    }

    /// The root that issued the running TLS certificate. GetMeta's key material
    /// follows that listener, not a chain-read current epoch.
    fn rpc_listener_root(&self) -> Result<&RootKeys> {
        self.keyring
            .roots
            .iter()
            .find(|root| root.ca.key.public_key_der() == self.rpc_ca_pubkey)
            .context("no root matches the running TLS listener")
    }

    pub(crate) fn spawn_auth_info_refresh(&self) {
        let state = self.clone();
        tokio::spawn(async move {
            let mut delay = AUTH_INFO_REFRESH;
            loop {
                tokio::time::sleep(delay).await;
                delay = match state.fetch_auth_info().await {
                    Ok(_) => AUTH_INFO_REFRESH,
                    Err(err) => {
                        warn!("auth info refresh failed: {err:#}");
                        AUTH_INFO_FAILURE_RETRY
                    }
                };
            }
        });
    }

    #[cfg(test)]
    async fn age_auth_info(&self, age: Duration) {
        self.auth_api_info.invalidate(&()).await;
        let mut guard = self.auth_info.write().await;
        if let Some(snap) = guard.as_mut() {
            snap.loaded_at = Instant::now().checked_sub(age).unwrap_or_else(Instant::now);
        }
    }

    fn epoch_root(&self, epoch: u32) -> Result<&RootKeys> {
        self.keyring
            .roots
            .get(epoch as usize)
            .with_context(|| format!("root epoch {epoch} is not held by this KMS"))
    }

    pub async fn restart_requested(&self) {
        self.restart.notified().await
    }

    async fn current_epoch_from_info(&self) -> Result<u32> {
        let info = self.fetch_auth_info().await?;
        self.keyring.servable_epoch(info.root_epochs)
    }

    /// Resolve this request from its authorization result; no serving epoch is cached.
    fn authorized_epoch(
        &self,
        result: &AuthorizationResult,
        requested: Option<u32>,
    ) -> Result<u32> {
        if !result.authorized {
            ra_rpc::bail!(
                CODE_FORBIDDEN,
                "Authorization denied: {}",
                result.rejection_reason
            );
        }
        let current = if self.config.auth_api.is_dev() {
            self.keyring.latest()
        } else {
            let current = result
                .current_root()?
                .context("Root epoch not registered")?;
            self.keyring
                .servable_epoch(RootEpochRegistry::Current(current))?
        };
        let epoch = requested.unwrap_or(current);
        if epoch > current {
            bail!("root epoch {epoch} is not active; the current one is {current}");
        }
        self.epoch_root(epoch)?;
        Ok(epoch)
    }

    /// Keep the running TLS issuer consistent with default key responses until reload.
    fn ensure_rpc_ca(&self, current_epoch: u32) -> Result<()> {
        if self.epoch_root(current_epoch)?.ca.key.public_key_der() != self.rpc_ca_pubkey {
            self.restart.notify_one();
            bail!("the RPC root CA changed; retry after the TLS certificate is refreshed");
        }
        Ok(())
    }
}

/// Wait for the registered current roots to issue the RPC certificate at startup.
/// An epoch-0 keyring may start while the info endpoint is unreachable, but
/// key release still requires an authorization result with registered roots.
pub(crate) async fn wait_for_servable_epoch(
    config: &KmsConfig,
    keyring: &Keyring,
) -> (u32, Option<GetInfoResponse>) {
    const RETRY: Duration = Duration::from_secs(10);
    loop {
        match config.auth_api.get_info().await {
            Ok(info) => match keyring.servable_epoch(info.root_epochs) {
                Ok(epoch) => return (epoch, Some(info)),
                Err(err) => {
                    warn!("not serving yet: {err:#}; retrying in {}s", RETRY.as_secs());
                    tokio::time::sleep(RETRY).await;
                }
            },
            Err(err) if keyring.latest() == 0 => {
                warn!("skipping the root epoch check: {err:#}");
                return (0, None);
            }
            Err(err) => {
                warn!("not serving yet: {err:#}; retrying in {}s", RETRY.as_secs());
                tokio::time::sleep(RETRY).await;
            }
        }
    }
}

struct AppKeys {
    disk_crypt_key: Vec<u8>,
    env_crypt_key: Vec<u8>,
    k256_key: Vec<u8>,
    k256_signature: Vec<u8>,
    sealed_env_key: Vec<u8>,
    sealed_env_xwing_key: Vec<u8>,
    app_key_seed: Vec<u8>,
}

/// The SealedEnv receiver private key of `version`: the X25519 key of version 1
/// or the X-Wing seed of version 2. The two are derived independently because
/// the published version 1 public key does not resist a quantum attacker, so
/// the version 2 key must not be computable from the version 1 key.
fn derive_sealed_env_key(
    root: &RootKeys,
    app_id: &[u8],
    app_epoch: u32,
    version: u32,
) -> Result<[u8; 32]> {
    ensure_app_id_len(app_id)?;
    if let Some(seed) = &root.seed {
        let app = seed.app(app_id, app_epoch)?;
        return match version {
            1 => app.sealed_env_key(),
            2 => app.sealed_env_xwing_key(),
            _ => bail!("unsupported sealed env version {version}"),
        };
    }
    let ca_secret = p256::SecretKey::from_pkcs8_der(root.ca.key.serialized_der())?;
    kdf::derive_key_with_salt(
        format!("dstack-sealed-env-v{version}").as_bytes(),
        &ca_secret.to_bytes(),
        &[app_id, &app_epoch_context(app_epoch)],
        32,
    )
    .map_err(|_| anyhow!("failed to derive sealed env key"))?
    .try_into()
    .map_err(|_| anyhow!("invalid sealed env key length"))
}

fn derive_env_crypt_key(root: &RootKeys, app_id: &[u8], app_epoch: u32) -> Result<[u8; 32]> {
    if let Some(seed) = &root.seed {
        return seed.app(app_id, app_epoch)?.env_crypt_key();
    }
    kdf::derive_dh_secret(
        &root.ca.key,
        &[app_id, b"env-encrypt-key", &app_epoch_context(app_epoch)],
    )
    .context("Failed to derive env encrypt key")
}

fn derive_app_keys(
    root: &RootKeys,
    app_id: &[u8],
    instance_id: &[u8],
    app_epoch: u32,
) -> Result<AppKeys> {
    let Some(seed) = &root.seed else {
        return derive_app_keys_v1(root, app_id, instance_id, app_epoch);
    };
    let app = seed.app(app_id, app_epoch)?;
    let k256_key = app.k256_key()?;
    Ok(AppKeys {
        disk_crypt_key: app.disk_crypt_key(instance_id)?.to_vec(),
        env_crypt_key: app.env_crypt_key()?.to_vec(),
        k256_signature: sign_app_k256_key(&root.k256, app_id, app_epoch, &k256_key)?,
        k256_key: k256_key.to_bytes().to_vec(),
        sealed_env_key: app.sealed_env_key()?.to_vec(),
        sealed_env_xwing_key: app.sealed_env_xwing_key()?.to_vec(),
        app_key_seed: app.guest_seed()?.to_vec(),
    })
}

fn derive_app_keys_v1(
    root: &RootKeys,
    app_id: &[u8],
    instance_id: &[u8],
    app_epoch: u32,
) -> Result<AppKeys> {
    let disk_crypt_key = kdf::derive_dh_secret(
        &root.ca.key,
        &[
            app_id,
            instance_id,
            b"app-disk-crypt-key",
            &app_epoch_context(app_epoch),
        ],
    )
    .context("Failed to derive app disk key")?;
    let env_crypt_key = derive_env_crypt_key(root, app_id, app_epoch)?;
    let (k256_key, k256_signature) =
        derive_k256_key(&root.k256, app_id, app_epoch).context("Failed to derive app ecdsa key")?;
    let sealed_env_key = derive_sealed_env_key(root, app_id, app_epoch, 1)?.to_vec();
    let sealed_env_xwing_key = derive_sealed_env_key(root, app_id, app_epoch, 2)?.to_vec();
    Ok(AppKeys {
        disk_crypt_key: disk_crypt_key.to_vec(),
        env_crypt_key: env_crypt_key.to_vec(),
        k256_key: k256_key.to_bytes().to_vec(),
        k256_signature,
        sealed_env_key,
        sealed_env_xwing_key,
        app_key_seed: Vec::new(),
    })
}

/// The attestation of an epoch's root keys; empty if it has none.
pub(crate) fn read_root_attestation(paths: &RootKeyPaths) -> Result<Vec<u8>> {
    match fs::read(&paths.attestation) {
        Ok(attestation) => Ok(attestation),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(err).context("failed to read root key attestation"),
    }
}

pub(crate) fn read_root_epoch(config: &KmsConfig) -> Result<u32> {
    fs::read_to_string(config.root_epoch())
        .context("failed to read root epoch file")?
        .trim()
        .parse()
        .context("invalid root epoch file")
}

pub struct RpcHandler {
    state: KmsState,
    attestation: ClientAttestation,
    remote_endpoint: Option<RemoteEndpoint>,
}

impl RpcHandler {
    pub(crate) fn from_context(context: CallContext<'_, KmsState>) -> Self {
        Self {
            state: context.state.clone(),
            attestation: context.attestation,
            remote_endpoint: context.remote_endpoint,
        }
    }

    /// Count a key release and log it, regardless of the metrics setting.
    fn audit_key_release(
        &self,
        release: KeyRelease,
        boot_info: &BootInfo,
        requested: &str,
        returned: &str,
        cached: bool,
    ) {
        self.state.metrics().record_key_release(release);
        let (listener, operation) = release.labels();
        info!(
            target: "dstack_kms::audit",
            listener,
            operation,
            app_id = %hex::encode(&boot_info.app_id),
            instance_id = %instance_id_text(boot_info),
            remote = ?self.remote_endpoint,
            requested_epoch = requested,
            returned_epoch = returned,
            cached,
            "key release"
        );
    }

    /// Log a key request refused after the caller was identified.
    fn audit_denial<T>(
        &self,
        release: KeyRelease,
        boot_info: &BootInfo,
        result: Result<T>,
    ) -> Result<T> {
        if let Err(err) = &result {
            let (listener, operation) = release.labels();
            warn!(
                target: "dstack_kms::audit",
                listener,
                operation,
                app_id = %hex::encode(&boot_info.app_id),
                instance_id = %instance_id_text(boot_info),
                os_image_hash = %hex::encode(&boot_info.os_image_hash),
                remote = ?self.remote_endpoint,
                error = %ra_rpc::log_text(&format_args!("{err:#}")),
                "key release denied"
            );
        }
        result
    }

    fn audit_env_pubkey<T>(&self, operation: &str, app_id: &[u8], result: &Result<T>) {
        let app_id = tracing::field::display(hex::encode(app_id));
        match result {
            Ok(_) => info!(
                target: "dstack_kms::audit",
                operation,
                app_id,
                remote = ?self.remote_endpoint,
                "env public key served"
            ),
            Err(err) => warn!(
                target: "dstack_kms::audit",
                operation,
                app_id,
                remote = ?self.remote_endpoint,
                error = %ra_rpc::log_text(&format_args!("{err:#}")),
                "env public key refused"
            ),
        }
    }

    fn self_allowed_cached(&self, operation: Operation) -> bool {
        self.state.self_allowed.contains_key(&operation)
    }

    /// Sign `csr` for the CVM `attestation` was verified to describe.
    async fn sign_attested_csr(
        &self,
        csr: &CertSigningRequestV2,
        attestation: &VerifiedAttestation,
        request: &SignCertRequest,
        cached: bool,
    ) -> Result<SignCertResponse> {
        let auth_api = &self.state.config.auth_api;
        let boot_info = auth_api
            .boot_info(attestation, true, &request.vm_config)
            .await?;
        let result = async {
            // The epoch the CVM booted with, as its measurement records it, so the
            // requester cannot choose; the current one where nothing records it.
            let measured_app_epoch = attestation.decode_app_epoch()?;
            let app_info = self
                .ensure_app_attestation_allowed(
                    attestation,
                    boot_info.clone(),
                    &request.vm_config,
                    &request.launch_ticket,
                    Operation::AppGetCert,
                    RequestedAppEpochs {
                        root: None,
                        app: measured_app_epoch,
                    },
                )
                .await?;
            ensure_key_release_allowed(&app_info.boot_info, (&self.state.config).into())?;
            let root = self.state.epoch_root(app_info.root_epoch)?;
            let app_ca =
                self.derive_app_ca(&app_info.boot_info.app_id, root, app_info.app_epoch)?;
            // Stamp the identity verified above, not the requester's own claims.
            // Runtime measurements (`false`) are what certificates have always carried.
            let cert_app_info = attestation
                .decode_app_info_ex(false, &request.vm_config)
                .context("Failed to decode the verified app info")?;
            let cert = app_ca
                .sign_csr(
                    csr,
                    Some(&cert_app_info),
                    Some(app_info.app_epoch),
                    "app:custom",
                )
                .context("Failed to sign certificate")?;
            self.audit_key_release(
                KeyRelease::AppCert,
                &app_info.boot_info,
                &format!("root current app {}", epoch_label(measured_app_epoch)),
                &format!("root {} app {}", app_info.root_epoch, app_info.app_epoch),
                cached,
            );
            Ok(SignCertResponse {
                certificate_chain: vec![
                    cert.pem(),
                    app_ca.pem_cert.clone(),
                    root.ca.pem_cert.clone(),
                ],
            })
        }
        .await;
        self.audit_denial(KeyRelease::AppCert, &boot_info, result)
    }

    pub(crate) async fn handover_keys(
        self,
        release: KeyRelease,
        request: GetKmsKeyRequest,
    ) -> Result<KmsKeyResponse> {
        // reject anonymous callers before the self check reaches the backend
        let att = self.ensure_attested().await?;
        let cached = self.self_allowed_cached(Operation::KmsExportKeys);
        self.ensure_self_allowed(Operation::KmsExportKeys)
            .await
            .context("KMS self authorization failed")?;
        let auth_api = &self.state.config.auth_api;
        let info = auth_api.boot_info(att, false, &request.vm_config).await?;
        let result = async {
            self.ensure_kms_allowed(att, &info, &request.vm_config, &request.launch_ticket)
                .await?;
            ensure_key_release_allowed(&info, (&self.state.config).into())
        }
        .await;
        self.audit_denial(release, &info, result)?;
        let returned = format!("root 0..={}", self.state.keyring.latest());
        self.audit_key_release(release, &info, "all", &returned, cached);
        Ok(KmsKeyResponse {
            temp_ca_key: self.state.temp_ca.key.serialize_pem(),
            keys: self
                .state
                .keyring
                .roots
                .iter()
                .map(|root| match &root.seed {
                    Some(seed) => KmsKeys {
                        root_seed: seed.as_bytes().to_vec(),
                        attestation: root.attestation.clone(),
                        ..Default::default()
                    },
                    None => KmsKeys {
                        ca_key: root.ca.key.serialize_pem(),
                        k256_key: root.k256.to_bytes().to_vec(),
                        attestation: root.attestation.clone(),
                        root_seed: Vec::new(),
                    },
                })
                .collect(),
        })
    }
}

/// An epoch selector for the audit log.
fn epoch_label(epoch: Option<u32>) -> String {
    epoch.map_or("current".into(), |epoch| epoch.to_string())
}

#[derive(Default)]
struct RequestedAppEpochs {
    root: Option<u32>,
    app: Option<u32>,
}

struct BootConfig {
    boot_info: BootInfo,
    gateway_app_id: String,
    root_epoch: u32,
    app_epoch: u32,
}

pub(crate) fn build_boot_info_for_attestation(
    att: &VerifiedAttestation,
    use_boottime_mr: bool,
    vm_config_str: &str,
) -> Result<BootInfo> {
    let boot_info = if att.report.amd_snp_report().is_some() {
        amd_attest::build_amd_snp_boot_info_from_verified_attestation_and_vm_config(
            att,
            resolve_vm_config(vm_config_str, &att.config)?,
        )?
    } else {
        build_boot_info(att, use_boottime_mr, vm_config_str)?
    };
    ensure_app_id_len(&boot_info.app_id)?;
    Ok(boot_info)
}

fn instance_id_text(boot_info: &BootInfo) -> String {
    match &boot_info.instance_id[..] {
        [] => "UNKNOWN".to_string(),
        id => hex::encode(id),
    }
}

/// The per-platform local key-release opt-ins, read from `KmsConfig`.
///
/// Carried as a named struct rather than positional bools so that adding a
/// platform does not silently reorder an existing call site.
#[derive(Debug, Clone, Copy, Default)]
struct KeyReleasePolicy {
    snp: bool,
    aws_nitro_tpm: bool,
    nitro_enclave: bool,
}

impl From<&KmsConfig> for KeyReleasePolicy {
    fn from(config: &KmsConfig) -> Self {
        Self {
            snp: config.sev_snp_key_release,
            aws_nitro_tpm: config.aws_nitro_tpm_key_release,
            nitro_enclave: config.nitro_enclave_key_release,
        }
    }
}

/// A missing ticket is denied like an unknown one; say which, since an older
/// VMM or guest drops the ticket silently.
fn ensure_ticket_presented(
    response: &AuthorizationResult,
    launch_ticket: &str,
    hint: &str,
) -> Result<()> {
    if !response.authorized
        && launch_ticket.is_empty()
        && response
            .rejection_reason
            .eq_ignore_ascii_case("invalid launch ticket")
    {
        ra_rpc::bail!(
            CODE_FORBIDDEN,
            "Authorization denied: {}: no launch ticket was presented; {hint}",
            response.rejection_reason
        );
    }
    Ok(())
}

/// A KMS self-check denial is server-side unavailability, not a guest-app 403.
fn map_self_auth_denial(err: anyhow::Error) -> anyhow::Error {
    if ra_rpc::code_of(&err) == Some(CODE_FORBIDDEN) {
        err.context("KMS is not authorized to serve")
            .with_code(CODE_UNAVAILABLE)
    } else {
        err
    }
}

fn ensure_key_release_allowed(boot_info: &BootInfo, policy: KeyReleasePolicy) -> Result<()> {
    match boot_info.tee_variant {
        TeeVariant::DstackAmdSevSnp if !policy.snp => {
            bail!("amd sev-snp key release is not enabled")
        }
        TeeVariant::DstackAwsNitroTpm if !policy.aws_nitro_tpm => {
            bail!("aws nitro-tpm key release is not enabled")
        }
        TeeVariant::DstackNitroEnclave if !policy.nitro_enclave => {
            bail!("aws nitro enclave key release is not enabled")
        }
        _ => Ok(()),
    }
}

impl RpcHandler {
    async fn ensure_self_allowed(&self, operation: Operation) -> Result<u32> {
        self.ensure_self_allowed_inner(operation)
            .await
            .map_err(map_self_auth_denial)
    }

    async fn ensure_self_allowed_inner(&self, operation: Operation) -> Result<u32> {
        if !self.state.config.enforce_self_authorization {
            let epoch = self.state.current_epoch_from_info().await?;
            self.state.ensure_rpc_ca(epoch)?;
            return Ok(epoch);
        }
        let boot_info = self
            .state
            .self_boot_info
            .try_get_with(
                (),
                local_kms_boot_info(
                    &self.state.config.auth_api,
                    &self.state.attestation_verifier,
                ),
            )
            .await
            .map_err(ra_rpc::from_shared)
            .context("Failed to load cached self boot info")?;
        let response = self
            .state
            .self_allowed
            .try_get_with(operation, async {
                let response = self
                    .state
                    .config
                    .auth_api
                    .authorize_kms(&boot_info, operation, None, "")
                    .await
                    .context("Failed to call self KMS auth check")?;
                let epoch = self.state.authorized_epoch(&response, None)?;
                self.state.ensure_rpc_ca(epoch)?;
                Ok::<_, anyhow::Error>(response)
            })
            .await
            .map_err(ra_rpc::from_shared)?;
        let epoch = self.state.authorized_epoch(&response, None)?;
        Ok(epoch)
    }

    async fn ensure_attested(&self) -> Result<&VerifiedAttestation> {
        self.attestation
            .resolve()
            .await?
            .context("No attestation provided")
    }

    async fn ensure_kms_allowed(
        &self,
        att: &VerifiedAttestation,
        boot_info: &BootInfo,
        vm_config: &str,
        launch_ticket: &str,
    ) -> Result<()> {
        // Handover approval covers the highest exported epoch and all older roots.
        let response = self
            .state
            .config
            .auth_api
            .authorize_kms(
                boot_info,
                Operation::KmsImportKeys,
                Some(self.state.keyring.latest()),
                launch_ticket,
            )
            .await?;
        ensure_ticket_presented(
            &response,
            launch_ticket,
            "pass this instance's ticket in the Onboard request",
        )?;
        self.state.authorized_epoch(&response, None)?;
        self.ensure_attestation_policy(att, vm_config, boot_info, &response)
            .await
    }

    async fn ensure_app_attestation_allowed(
        &self,
        att: &VerifiedAttestation,
        boot_info: BootInfo,
        vm_config: &str,
        launch_ticket: &str,
        operation: Operation,
        epochs: RequestedAppEpochs,
    ) -> Result<BootConfig> {
        let response = self
            .state
            .config
            .auth_api
            .authorize_app(
                &boot_info,
                operation,
                epochs.root,
                epochs.app,
                launch_ticket,
            )
            .await?;
        ensure_ticket_presented(
            &response,
            launch_ticket,
            "check that the VMM and the guest OS support launch tickets",
        )?;
        let root_epoch = self.state.authorized_epoch(&response, epochs.root)?;
        let app_epoch = epochs.app.unwrap_or(response.current_app_epoch);
        if app_epoch > response.current_app_epoch {
            bail!("requested app epoch is not active");
        }
        self.ensure_attestation_policy(att, vm_config, &boot_info, &response)
            .await?;
        Ok(BootConfig {
            boot_info,
            gateway_app_id: response.gateway_app_id,
            root_epoch,
            app_epoch,
        })
    }

    async fn ensure_attestation_policy(
        &self,
        att: &VerifiedAttestation,
        vm_config: &str,
        boot_info: &BootInfo,
        response: &AuthorizationResult,
    ) -> Result<()> {
        let current_epoch = if self.state.config.auth_api.is_dev() {
            self.state.keyring.latest()
        } else {
            response.current_root_epoch
        };
        self.state.ensure_rpc_ca(current_epoch)?;
        // SNP rootfs/app/config binding is handled by the SNP launch-measurement
        // helper above. The legacy OS-image verifier is TDX-oriented and still
        // rejects SNP quotes; keep SNP on the explicit fail-closed helper path.
        if boot_info.tee_variant != TeeVariant::DstackAmdSevSnp {
            self.state
                .verifier
                .verify_os_image_hash(vm_config.into(), att, &mut VerificationDetails::default())
                .await
                .context("Failed to verify os image hash")?;
        }
        Ok(())
    }

    fn derive_app_ca(&self, app_id: &[u8], root: &RootKeys, app_epoch: u32) -> Result<CaCert> {
        let app_key = match &root.seed {
            Some(seed) => seed.app(app_id, app_epoch)?.ca_key()?,
            None => {
                let epoch_context = app_epoch_context(app_epoch);
                kdf::derive_p256_key_pair(&root.ca.key, &[app_id, b"app-ca", &epoch_context])
                    .context("Failed to derive app CA key")?
            }
        };
        let req = CertRequest::builder()
            .key(&app_key)
            .org_name("Dstack")
            .subject("Dstack App CA")
            .ca_level(0)
            .app_id(app_id)
            .special_usage("app:ca")
            .build();
        let app_ca = root.ca.sign(req).context("Failed to sign App CA")?;
        Ok(CaCert::from_parts(app_key, app_ca))
    }
}

impl KmsRpc for RpcHandler {
    async fn get_app_key(self, request: GetAppKeyRequest) -> Result<AppKeyResponse> {
        if request.api_version > 1 {
            bail!("Unsupported API version: {}", request.api_version);
        }
        // reject anonymous callers before the self check reaches the backend
        let att = self.ensure_attested().await?;
        let cached = self.self_allowed_cached(Operation::KmsServe);
        self.ensure_self_allowed(Operation::KmsServe)
            .await
            .context("KMS self authorization failed")?;
        let auth_api = &self.state.config.auth_api;
        let boot_info = auth_api.boot_info(att, false, &request.vm_config).await?;
        let result = async {
            let BootConfig {
                boot_info,
                gateway_app_id,
                root_epoch,
                app_epoch,
            } = self
                .ensure_app_attestation_allowed(
                    att,
                    boot_info.clone(),
                    &request.vm_config,
                    &request.launch_ticket,
                    Operation::AppGetKey,
                    RequestedAppEpochs {
                        root: request.root_epoch,
                        app: request.app_epoch,
                    },
                )
                .await
                .context("App not allowed")?;
            ensure_key_release_allowed(&boot_info, (&self.state.config).into())?;
            let root = self.state.epoch_root(root_epoch)?;
            if root.seed.is_some() && !request.app_key_seed {
                bail!(
                    "root epoch {root_epoch} uses key format v2, which this guest does not \
                     support; upgrade the guest image"
                );
            }
            let keys = derive_app_keys(root, &boot_info.app_id, &boot_info.instance_id, app_epoch)?;
            self.audit_key_release(
                KeyRelease::AppKey,
                &boot_info,
                &format!(
                    "root {} app {}",
                    epoch_label(request.root_epoch),
                    epoch_label(request.app_epoch)
                ),
                &format!("root {root_epoch} app {app_epoch}"),
                cached,
            );

            Ok(AppKeyResponse {
                ca_cert: root.ca.pem_cert.clone(),
                disk_crypt_key: keys.disk_crypt_key,
                env_crypt_key: keys.env_crypt_key,
                k256_key: keys.k256_key,
                k256_signature: keys.k256_signature,
                tproxy_app_id: gateway_app_id.clone(),
                gateway_app_id,
                os_image_hash: boot_info.os_image_hash,
                root_epoch,
                sealed_env_key: keys.sealed_env_key,
                sealed_env_xwing_key: keys.sealed_env_xwing_key,
                app_epoch,
                app_key_seed: keys.app_key_seed,
            })
        }
        .await;
        self.audit_denial(KeyRelease::AppKey, &boot_info, result)
    }

    async fn get_app_env_encrypt_pub_key(self, request: AppId) -> Result<PublicKeyResponse> {
        ensure_app_id_len(&request.app_id)?;
        let result = async {
            let root = self.state.rpc_listener_root()?;
            if let Some(cached) = self.state.env_encrypt_pubkeys.get(&request.app_id).await {
                self.state.metrics.record_cache_lookup(true);
                return self
                    .state
                    .sign_env_pubkey_response(root, &request.app_id, cached);
            }
            // Hits skip the chain. A miss still self-checks so a revoked KMS or
            // a currentRootEpoch bump is noticed within the 10-minute TTL
            // (including epoch/ensure_rpc_ca when self-auth is disabled).
            self.ensure_self_allowed(Operation::KmsServe)
                .await
                .context("KMS self authorization failed")?;
            self.state.metrics.record_cache_lookup(false);
            let cached = self
                .state
                .env_encrypt_pubkeys
                .try_get_with(request.app_id.clone(), async {
                    self.state
                        .build_app_env_encrypt_pub_key(root, &request.app_id)
                        .await
                })
                .await
                .map_err(ra_rpc::from_shared)?;
            self.state
                .sign_env_pubkey_response(root, &request.app_id, cached)
        }
        .await;
        self.audit_env_pubkey("app_env_encrypt_pubkey", &request.app_id, &result);
        result
    }

    async fn get_sealed_env_pub_key(
        self,
        request: SealedEnvPubKeyRequest,
    ) -> Result<SealedEnvPubKeyResponse> {
        ensure_app_id_len(&request.app_id)?;
        let result = async {
            let epoch = self.ensure_self_allowed(Operation::KmsServe).await?;
            let root = self.state.epoch_root(epoch)?;
            let current = self.state.app_epoch(&request.app_id).await?;
            let app_epoch = request.app_epoch.unwrap_or(current);
            if app_epoch > current {
                bail!("app epoch {app_epoch} is beyond the current app epoch {current}");
            }
            let secret = derive_sealed_env_key(root, &request.app_id, app_epoch, 1)?;
            let public_key =
                x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(secret)).to_bytes();
            let timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .context("system time before UNIX epoch")?
                .as_secs();
            let xwing_public_key = sealed_env_xwing_public_key(&derive_sealed_env_key(
                root,
                &request.app_id,
                app_epoch,
                2,
            )?)?;
            let sign = |version: &str, public_key: &[u8]| {
                let message = [
                    &epoch.to_be_bytes()[..],
                    &app_epoch.to_be_bytes(),
                    public_key,
                    &timestamp.to_be_bytes(),
                ]
                .concat();
                // An older epoch's key may be retired. A distinct tag keeps verifiers
                // that expect the current key from accepting it.
                let prefix = if app_epoch == current {
                    format!("dstack-sealed-env-pubkey-{version}")
                } else {
                    format!("dstack-sealed-env-pubkey-historical-{version}")
                };
                sign_message(&root.k256, prefix.as_bytes(), &request.app_id, &message)
            };
            Ok(SealedEnvPubKeyResponse {
                signature: sign("v1", &public_key)?,
                xwing_signature: sign("v2", &xwing_public_key)?,
                public_key: public_key.to_vec(),
                xwing_public_key,
                root_epoch: epoch,
                app_epoch,
                timestamp,
            })
        }
        .await;
        self.audit_env_pubkey("app_sealed_env_pubkey", &request.app_id, &result);
        result
    }

    async fn get_meta(self) -> Result<GetMetaResponse> {
        let info = self.state.get_meta_auth_info().await?;
        let root = self.state.rpc_listener_root()?;
        let k256_pubkey = root.k256.verifying_key().to_sec1_bytes().to_vec();
        let bootstrap_info = (!root.attestation.is_empty()).then(|| BootstrapResponse {
            ca_pubkey: root.ca.key.public_key_der(),
            k256_pubkey: k256_pubkey.clone(),
            attestation: root.attestation.clone(),
        });
        Ok(GetMetaResponse {
            ca_cert: root.ca.pem_cert.clone(),
            allow_any_upgrade: self.state.inner.config.auth_api.is_dev(),
            k256_pubkey,
            bootstrap_info,
            is_dev: self.state.config.auth_api.is_dev(),
            kms_contract_address: info.kms_contract_address,
            chain_id: info.chain_id,
            gateway_app_id: info.gateway_app_id,
            app_auth_implementation: info.app_implementation,
            os_image_verification: Some(true),
            auth_api_info: info.auth_api_info,
        })
    }

    async fn get_kms_key(self, request: GetKmsKeyRequest) -> Result<KmsKeyResponse> {
        if !self.state.config.onboard.public_key_handover {
            bail!(
                "public KMS key handover is disabled; onboard through the admin listener with \
                 the source admin token, or set core.onboard.public_key_handover = true"
            );
        }
        self.handover_keys(KeyRelease::RpcHandover, request).await
    }

    async fn get_temp_ca_cert(self) -> Result<GetTempCaCertResponse> {
        let epoch = self.ensure_self_allowed(Operation::KmsServe).await?;
        if self.state.config.enforce_self_authorization {
            let boot_info = self
                .state
                .self_boot_info
                .get(&())
                .await
                .context("missing authorized KMS boot info")?;
            ensure_key_release_allowed(&boot_info, (&self.state.config).into())?;
        }
        Ok(GetTempCaCertResponse {
            temp_ca_cert: self.state.temp_ca.pem_cert.clone(),
            temp_ca_key: self.state.temp_ca.key.serialize_pem(),
            ca_cert: self.state.epoch_root(epoch)?.ca.pem_cert.clone(),
        })
    }

    async fn sign_cert(self, request: SignCertRequest) -> Result<SignCertResponse> {
        // reject an unauthenticated CSR before the self check reaches the backend
        let csr = match request.api_version {
            1 => {
                let csr = CertSigningRequestV1::decode(&mut &request.csr[..])
                    .context("Failed to parse csr")?;
                csr.verify(&request.signature)
                    .context("Failed to verify csr signature")?;
                csr.try_into().context("Failed to upgrade csr v1 to v2")?
            }
            2 => {
                let csr = CertSigningRequestV2::decode(&mut &request.csr[..])
                    .context("Failed to parse csr")?;
                csr.verify(&request.signature)
                    .context("Failed to verify csr signature")?;
                csr
            }
            _ => bail!("Unsupported API version: {}", request.api_version),
        };
        let attestation = csr
            .attestation
            .clone()
            .into_v1()
            .verify_with_ra_pubkey(&csr.pubkey, &self.state.attestation_verifier)
            .await
            .map_err(ra_rpc::classify_quote_error)?;
        let cached = self.self_allowed_cached(Operation::KmsServe);
        self.ensure_self_allowed(Operation::KmsServe)
            .await
            .context("KMS self authorization failed")?;
        self.sign_attested_csr(&csr, &attestation, &request, cached)
            .await
    }
}

impl RpcCall<KmsState> for RpcHandler {
    type PrpcService = KmsServer<Self>;

    fn construct(context: CallContext<'_, KmsState>) -> Result<Self> {
        Ok(RpcHandler::from_context(context))
    }
}

pub fn rpc_methods() -> &'static [&'static str] {
    <KmsServer<RpcHandler>>::supported_methods()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::main_service::amd_attest::{
        compute_expected_measurement, MeasurementInput, OvmfSectionParam,
    };
    use cc_eventlog::RuntimeEvent;
    use sha2::{Digest, Sha256, Sha384};
    use std::{path::Path, time::Duration};

    #[test]
    fn an_empty_keyring_serves_no_epoch() {
        for registry in [RootEpochRegistry::Unchecked, RootEpochRegistry::Empty] {
            assert!(servable_epoch(&[], registry).is_err());
        }
    }

    const SNP_ENABLED: KeyReleasePolicy = KeyReleasePolicy {
        snp: true,
        aws_nitro_tpm: false,
        nitro_enclave: false,
    };
    const NITRO_ENCLAVE_ENABLED: KeyReleasePolicy = KeyReleasePolicy {
        snp: false,
        aws_nitro_tpm: false,
        nitro_enclave: true,
    };

    use std::collections::BTreeMap;

    fn hex_of(byte: u8, len: usize) -> String {
        hex::encode(vec![byte; len])
    }

    fn valid_snp_measurement_input() -> MeasurementInput {
        let rootfs_hash = hex_of(0x33, 32);
        MeasurementInput {
            base_cmdline: format!("console=ttyS0 dstack.rootfs_hash={rootfs_hash}"),
            ovmf_hash: hex_of(0x44, 48),
            kernel_hash: hex_of(0x55, 32),
            initrd_hash: hex_of(0x66, 32),
            sev_hashes_table_gpa: 0x80_1000,
            sev_es_reset_eip: 0xffff_fff0,
            vcpus: 2,
            vcpu_type: Some("epyc-v4".to_string()),
            guest_features: 1,
            ovmf_sections: vec![
                OvmfSectionParam {
                    gpa: 0x100000,
                    size: 0x2000,
                    section_type: 1,
                },
                OvmfSectionParam {
                    gpa: 0x80_0000,
                    size: 0x1000,
                    section_type: 0x10,
                },
                OvmfSectionParam {
                    gpa: 0x81_0000,
                    size: 0x1000,
                    section_type: 2,
                },
                OvmfSectionParam {
                    gpa: 0x82_0000,
                    size: 0x1000,
                    section_type: 3,
                },
            ],
        }
    }

    fn valid_snp_mr_config() -> dstack_types::mr_config::MrConfigV3 {
        dstack_types::mr_config::MrConfigV3::new(
            vec![0x11; 20],
            vec![0x22; 32],
            None,
            dstack_types::KeyProviderKind::None,
            Vec::new(),
            vec![0x99; 20],
        )
    }

    fn verified_snp_attestation(measurement: [u8; 48], chip_id: [u8; 64]) -> VerifiedAttestation {
        let mr_config = valid_snp_mr_config();
        verified_snp_attestation_with_config(measurement, chip_id, String::new(), &mr_config)
    }

    fn verified_snp_attestation_with_config(
        measurement: [u8; 48],
        chip_id: [u8; 64],
        config: String,
        mr_config: &dstack_types::mr_config::MrConfigV3,
    ) -> VerifiedAttestation {
        VerifiedAttestation {
            quote: ra_tls::attestation::AttestationQuote::DstackAmdSevSnp(
                ra_tls::attestation::SnpQuote {
                    report: Vec::new(),
                    cert_chain: Vec::new(),
                    mr_config: mr_config.to_canonical_json(),
                },
            ),
            runtime_events: Vec::new(),
            report_data: [0x42; 64],
            config,
            report: ra_tls::attestation::DstackVerifiedReport::DstackAmdSevSnp(
                dstack_attest::amd_sev_snp::VerifiedAmdSnpReport {
                    cpuid: Some(dstack_attest::amd_sev_snp::AmdSnpCpuid::from_eax(
                        0x00a0_0f11,
                    )),
                    measurement,
                    report_data: [0x42; 64],
                    host_data: mr_config.to_snp_host_data(),
                    chip_id,
                    tcb_info: dstack_attest::amd_sev_snp::AmdSnpTcbInfo::default(),
                    // This KMS lists no minimum of its own.
                    tcb_status: String::new(),
                },
            ),
        }
    }

    fn snp_measurement_document(
        input: &MeasurementInput,
    ) -> dstack_mr::sev::SnpMeasurementDocument {
        let measurement = dstack_mr::sev::sev_os_image_measurement_from_input(input)
            .unwrap()
            .to_cbor_vec();
        let sha256sum = format!(
            "{}  {}\n",
            hex::encode(sha2::Sha256::digest(&measurement)),
            dstack_types::SNP_MEASUREMENT_FILENAME
        )
        .into_bytes();
        dstack_mr::sev::SnpMeasurementDocument {
            checksum_file: sha256sum,
            measurement,
            vcpus: input.vcpus,
            vcpu_type: input.vcpu_type.clone(),
            guest_features: input.guest_features,
        }
    }

    fn snp_vm_config(
        input: &MeasurementInput,
        mr_config: &dstack_types::mr_config::MrConfigV3,
    ) -> String {
        let document = snp_measurement_document(input);
        serde_json::json!({
            "os_image_hash": hex::encode(dstack_types::image_hash_from_sha256sum(&document.checksum_file)),
            "sev_snp_measurement": serde_json::to_string(&document).unwrap(),
            "mr_config": mr_config.to_canonical_json(),
        })
        .to_string()
    }

    fn sha256_chunks(chunks: &[&[u8]]) -> Vec<u8> {
        let mut hasher = Sha256::new();
        for chunk in chunks {
            hasher.update(chunk);
        }
        hasher.finalize().to_vec()
    }

    fn replay_runtime_events_sha384(events: &[RuntimeEvent]) -> Vec<u8> {
        let mut pcr = [0u8; 48];
        for event in events {
            let mut hasher = Sha384::new();
            hasher.update(pcr);
            hasher.update(event.sha384_digest());
            pcr = hasher.finalize().into();
            if event.event == "system-ready" {
                break;
            }
        }
        pcr.to_vec()
    }

    fn aws_nitro_tpm_boot_pcrs(pcr4_byte: u8) -> BTreeMap<u16, Vec<u8>> {
        BTreeMap::from([
            (4, vec![pcr4_byte; 48]),
            (7, vec![0x77; 48]),
            (12, vec![0x12; 48]),
        ])
    }

    fn aws_nitro_tpm_os_image_hash(pcrs: &BTreeMap<u16, Vec<u8>>) -> Vec<u8> {
        sha256_chunks(&[&pcrs[&4], &pcrs[&7], &pcrs[&12]])
    }

    fn expected_aws_nitro_tpm_mr_system(
        pcrs: &BTreeMap<u16, Vec<u8>>,
        key_provider_info: &[u8],
    ) -> Vec<u8> {
        let mr_key_provider = sha256_chunks(&[key_provider_info]);
        sha256_chunks(&[&pcrs[&4], &pcrs[&7], &pcrs[&12], &mr_key_provider])
    }

    fn expected_aws_nitro_tpm_mr_aggregated(
        pcrs: &BTreeMap<u16, Vec<u8>>,
        runtime_events: &[RuntimeEvent],
    ) -> Vec<u8> {
        let launch_pcr = replay_runtime_events_sha384(runtime_events);
        sha256_chunks(&[&pcrs[&4], &pcrs[&7], &pcrs[&12], &launch_pcr])
    }

    fn runtime_event(event: &str, payload: Vec<u8>) -> RuntimeEvent {
        RuntimeEvent::new(event.to_string(), payload, Default::default())
    }

    fn verified_aws_nitro_tpm_attestation(
        compose_hash: Vec<u8>,
        pcr4_byte: u8,
    ) -> (VerifiedAttestation, String, Vec<u8>, Vec<u8>) {
        let key_provider_info = aws_nitro_tpm_key_provider_info();
        let runtime_events = aws_nitro_tpm_runtime_events(compose_hash, &key_provider_info);
        verified_aws_nitro_tpm_attestation_with_events(runtime_events, pcr4_byte, key_provider_info)
    }

    fn aws_nitro_tpm_key_provider_info() -> Vec<u8> {
        br#"{"name":"tpm","id":"aws-test"}"#.to_vec()
    }

    fn aws_nitro_tpm_runtime_events(
        compose_hash: Vec<u8>,
        key_provider_info: &[u8],
    ) -> Vec<RuntimeEvent> {
        vec![
            runtime_event("system-preparing", Vec::new()),
            runtime_event("app-id", vec![0x11; 20]),
            runtime_event("compose-hash", compose_hash),
            runtime_event("instance-id", vec![0x33; 20]),
            runtime_event("boot-mr-done", Vec::new()),
            runtime_event("key-provider", key_provider_info.to_vec()),
            runtime_event("storage-fs", vec![0x44; 32]),
            runtime_event("system-ready", Vec::new()),
        ]
    }

    fn verified_aws_nitro_tpm_attestation_with_events(
        runtime_events: Vec<RuntimeEvent>,
        pcr4_byte: u8,
        key_provider_info: Vec<u8>,
    ) -> (VerifiedAttestation, String, Vec<u8>, Vec<u8>) {
        let mut pcrs = aws_nitro_tpm_boot_pcrs(pcr4_byte);
        pcrs.insert(14, replay_runtime_events_sha384(&runtime_events));
        let os_image_hash = aws_nitro_tpm_os_image_hash(&pcrs);
        let vm_config = serde_json::json!({
            "os_image_hash": hex::encode(&os_image_hash),
        })
        .to_string();

        let attestation = VerifiedAttestation {
            quote: ra_tls::attestation::AttestationQuote::DstackAwsNitroTpm(
                ra_tls::attestation::DstackAwsNitroTpmQuote {
                    attestation_doc: Vec::new(),
                },
            ),
            runtime_events,
            report_data: [0x42; 64],
            config: String::new(),
            report: ra_tls::attestation::DstackVerifiedReport::DstackAwsNitroTpm(
                ra_tls::attestation::AwsNitroTpmVerifiedReport {
                    module_id: "i-aws-nitrotpm-test".to_string(),
                    pcrs,
                    public_key: Some(vec![0x55; 32]),
                    user_data: vec![0x42; 64],
                    nonce: Some(vec![0x66; 32]),
                    timestamp: 1,
                },
            ),
        };
        (attestation, vm_config, os_image_hash, key_provider_info)
    }

    fn verified_aws_nitro_tpm_pcrs(att: &VerifiedAttestation) -> &BTreeMap<u16, Vec<u8>> {
        match &att.report {
            ra_tls::attestation::DstackVerifiedReport::DstackAwsNitroTpm(report) => &report.pcrs,
            _ => panic!("expected AWS NitroTPM report"),
        }
    }

    fn verified_aws_nitro_tpm_pcrs_mut(
        att: &mut VerifiedAttestation,
    ) -> &mut BTreeMap<u16, Vec<u8>> {
        match &mut att.report {
            ra_tls::attestation::DstackVerifiedReport::DstackAwsNitroTpm(report) => {
                &mut report.pcrs
            }
            _ => panic!("expected AWS NitroTPM report"),
        }
    }

    #[test]
    fn a_denial_for_a_missing_ticket_says_none_was_presented() {
        let denied = |reason: &str| AuthorizationResult {
            authorized: false,
            rejection_reason: reason.into(),
            gateway_app_id: String::new(),
            current_root_epoch: 0,
            current_app_epoch: 0,
            current_root_epoch_hash: String::new(),
            latest_root_epoch: 0,
            latest_root_epoch_hash: String::new(),
        };
        let err =
            ensure_ticket_presented(&denied("Invalid launch ticket"), "", "hint").unwrap_err();
        assert!(
            err.to_string()
                .contains("no launch ticket was presented; hint"),
            "{err}"
        );
        assert_eq!(ra_rpc::code_of(&err), Some(CODE_FORBIDDEN), "{err:#}");
        // A presented ticket, or another denial, keeps the backend's reason alone.
        assert!(ensure_ticket_presented(&denied("invalid launch ticket"), "t", "hint").is_ok());
        assert!(ensure_ticket_presented(&denied("Compose hash not allowed"), "", "hint").is_ok());
    }
    #[test]
    fn build_boot_info_for_attestation_binds_aws_nitro_tpm_app_measurement() {
        let (attestation, vm_config, os_image_hash, key_provider_info) =
            verified_aws_nitro_tpm_attestation(vec![0x22; 32], 0x04);
        let boot_info = build_boot_info_for_attestation(&attestation, false, &vm_config)
            .expect("aws nitrotpm attestation should produce KMS boot info");
        let pcrs = verified_aws_nitro_tpm_pcrs(&attestation);

        assert_eq!(boot_info.tee_variant, TeeVariant::DstackAwsNitroTpm);
        assert_eq!(boot_info.tcb_status, "UpToDate");
        assert!(boot_info.advisory_ids.is_empty());
        assert_eq!(boot_info.app_id, vec![0x11; 20]);
        assert_eq!(boot_info.compose_hash, vec![0x22; 32]);
        assert_eq!(boot_info.instance_id, vec![0x33; 20]);
        assert_eq!(boot_info.key_provider_info, key_provider_info);
        assert_eq!(boot_info.os_image_hash, os_image_hash);
        assert_eq!(
            boot_info.mr_system,
            expected_aws_nitro_tpm_mr_system(pcrs, &boot_info.key_provider_info)
        );
        assert_eq!(
            boot_info.mr_aggregated,
            expected_aws_nitro_tpm_mr_aggregated(pcrs, &attestation.runtime_events)
        );

        let (changed_app_attestation, changed_app_vm_config, _, _) =
            verified_aws_nitro_tpm_attestation(vec![0x23; 32], 0x04);
        let changed_app_boot_info = build_boot_info_for_attestation(
            &changed_app_attestation,
            false,
            &changed_app_vm_config,
        )
        .expect("changed app identity should still decode");
        assert_eq!(boot_info.mr_system, changed_app_boot_info.mr_system);
        assert_ne!(boot_info.compose_hash, changed_app_boot_info.compose_hash);
        assert_ne!(boot_info.mr_aggregated, changed_app_boot_info.mr_aggregated);

        let (changed_boot_attestation, changed_boot_vm_config, _, _) =
            verified_aws_nitro_tpm_attestation(vec![0x22; 32], 0x05);
        let changed_boot_info = build_boot_info_for_attestation(
            &changed_boot_attestation,
            false,
            &changed_boot_vm_config,
        )
        .expect("changed verified boot PCRs should still decode");
        assert_ne!(boot_info.mr_system, changed_boot_info.mr_system);
        assert_ne!(boot_info.mr_aggregated, changed_boot_info.mr_aggregated);
    }

    #[test]
    fn aws_nitro_tpm_key_release_requires_explicit_enablement() {
        let (attestation, vm_config, _, _) =
            verified_aws_nitro_tpm_attestation(vec![0x22; 32], 0x04);
        let mut boot_info = build_boot_info_for_attestation(&attestation, false, &vm_config)
            .expect("aws nitrotpm attestation should produce KMS boot info");

        // disabled (the default) fails closed for the new AWS NitroTPM mode
        let err = ensure_key_release_allowed(&boot_info, KeyReleasePolicy::default()).unwrap_err();
        assert!(err.to_string().contains("not enabled"));
        // explicitly enabled permits it
        ensure_key_release_allowed(
            &boot_info,
            KeyReleasePolicy {
                aws_nitro_tpm: true,
                ..Default::default()
            },
        )
        .unwrap();

        // A TDX boot info is unaffected by the AWS gate even when it is disabled.
        boot_info.tee_variant = TeeVariant::DstackTdx;
        ensure_key_release_allowed(&boot_info, KeyReleasePolicy::default()).unwrap();
    }

    #[test]
    fn build_boot_info_for_attestation_binds_aws_nitro_tpm_pcr12() {
        let (mut attestation, vm_config, _, _) =
            verified_aws_nitro_tpm_attestation(vec![0x22; 32], 0x04);
        let boot_info = build_boot_info_for_attestation(&attestation, false, &vm_config)
            .expect("base aws nitrotpm boot info should decode");

        verified_aws_nitro_tpm_pcrs_mut(&mut attestation).insert(12, vec![0x99; 48]);
        let changed_pcr12_boot_info =
            build_boot_info_for_attestation(&attestation, false, &vm_config)
                .expect("changed PCR12 should still decode into a different boot identity");
        assert_ne!(boot_info.mr_system, changed_pcr12_boot_info.mr_system);
        assert_ne!(
            boot_info.mr_aggregated,
            changed_pcr12_boot_info.mr_aggregated
        );

        verified_aws_nitro_tpm_pcrs_mut(&mut attestation).remove(&12);
        let err = build_boot_info_for_attestation(&attestation, false, &vm_config)
            .expect_err("missing PCR12 must be rejected");
        assert!(
            format!("{err:#}").contains("PCR 12 not found"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn build_boot_info_for_attestation_rejects_reordered_aws_nitro_tpm_events() {
        let key_provider_info = aws_nitro_tpm_key_provider_info();
        let events = aws_nitro_tpm_runtime_events(vec![0x22; 32], &key_provider_info);
        let (mut attestation, vm_config, _, _) =
            verified_aws_nitro_tpm_attestation_with_events(events.clone(), 0x04, key_provider_info);

        attestation.runtime_events = events.clone();
        attestation.runtime_events.swap(2, 3);
        let err = build_boot_info_for_attestation(&attestation, false, &vm_config)
            .expect_err("runtime event reordering must be rejected");
        assert!(
            format!("{err:#}").contains("PCR14 mismatch"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn build_boot_info_for_attestation_rejects_aws_nitro_tpm_missing_pcr14() {
        let (mut attestation, vm_config, _, _) =
            verified_aws_nitro_tpm_attestation(vec![0x22; 32], 0x04);
        verified_aws_nitro_tpm_pcrs_mut(&mut attestation).remove(&14);

        let err = build_boot_info_for_attestation(&attestation, false, &vm_config)
            .expect_err("missing PCR14 must be rejected");

        assert!(format!("{err:#}").contains("PCR 14 not found"));
    }

    #[test]
    fn build_boot_info_for_attestation_accepts_aws_nitro_tpm_boottime_mr_for_runtime_quote() {
        // Regression: SignCert authorizes with use_boottime_mr=true, but the app
        // submits a full runtime quote whose PCR14 covers the whole event log.
        // Decode must bind the full replay to the quoted register and then take
        // the boot-mr-done snapshot for the MR, instead of rejecting the runtime
        // quote with "PCR14 mismatch".
        let (attestation, vm_config, _, _) =
            verified_aws_nitro_tpm_attestation(vec![0x22; 32], 0x04);

        let runtime = build_boot_info_for_attestation(&attestation, false, &vm_config)
            .expect("runtime-mr decode should succeed");
        let boottime = build_boot_info_for_attestation(&attestation, true, &vm_config)
            .expect("boottime-mr decode of a full runtime quote must not fail");

        // App identity is snapshot-independent.
        assert_eq!(runtime.app_id, boottime.app_id);
        assert_eq!(runtime.compose_hash, boottime.compose_hash);
        // The boot-time snapshot truncates the launch log at boot-mr-done, so
        // its aggregated MR differs from the full runtime MR.
        assert_ne!(runtime.mr_aggregated, boottime.mr_aggregated);
    }

    #[test]
    fn build_boot_info_for_attestation_accepts_snp_vm_config_path() {
        let input = valid_snp_measurement_input();
        let measurement = compute_expected_measurement(&input).unwrap();
        let mr_config = valid_snp_mr_config();
        let attestation = verified_snp_attestation(measurement, [0xab; 64]);
        let vm_config = snp_vm_config(&input, &mr_config);

        let boot_info = build_boot_info_for_attestation(&attestation, false, &vm_config)
            .expect("snp attestation should build boot info through vm_config path");

        assert_eq!(boot_info.tee_variant, TeeVariant::DstackAmdSevSnp);
        assert_eq!(boot_info.mr_aggregated.len(), 32);
        assert_eq!(
            boot_info.device_id,
            sha2::Sha256::digest([0xab; 64]).to_vec()
        );
        assert_eq!(boot_info.app_id, vec![0x11; 20]);
    }

    #[test]
    fn build_boot_info_for_attestation_uses_embedded_snp_vm_config_when_external_is_empty() {
        let input = valid_snp_measurement_input();
        let measurement = compute_expected_measurement(&input).unwrap();
        let mr_config = valid_snp_mr_config();
        let embedded_config = snp_vm_config(&input, &mr_config);
        let attestation = verified_snp_attestation_with_config(
            measurement,
            [0xab; 64],
            embedded_config,
            &mr_config,
        );

        let boot_info = build_boot_info_for_attestation(&attestation, false, "")
            .expect("snp local KMS attestation should use embedded vm_config");

        assert_eq!(boot_info.tee_variant, TeeVariant::DstackAmdSevSnp);
        assert_eq!(boot_info.mr_aggregated.len(), 32);
        assert_eq!(boot_info.app_id, vec![0x11; 20]);
    }

    #[test]
    fn build_boot_info_for_attestation_rejects_a_vm_config_differing_from_the_attested_one() {
        let input = valid_snp_measurement_input();
        let measurement = compute_expected_measurement(&input).unwrap();
        let mr_config = valid_snp_mr_config();
        let vm_config = snp_vm_config(&input, &mr_config);
        let attestation = verified_snp_attestation_with_config(
            measurement,
            [0xab; 64],
            vm_config.clone(),
            &mr_config,
        );
        let mut request: serde_json::Value = serde_json::from_str(&vm_config).unwrap();
        request["cpu_count"] = 8.into();

        let err = build_boot_info_for_attestation(&attestation, false, &request.to_string())
            .expect_err("a vm_config differing from the attested one must be rejected");
        assert!(format!("{err:#}").contains("does not match the config carried"));
        build_boot_info_for_attestation(&attestation, false, &vm_config)
            .expect("an identical copy is accepted");
    }

    #[test]
    fn build_boot_info_for_attestation_accepts_self_contained_snp_input_without_config() {
        let input = valid_snp_measurement_input();
        let measurement = compute_expected_measurement(&input).unwrap();
        let mr_config = valid_snp_mr_config();
        let attestation = verified_snp_attestation(measurement, [0xab; 64]);
        let vm_config = snp_vm_config(&input, &mr_config);

        let boot_info = build_boot_info_for_attestation(&attestation, false, &vm_config)
            .expect("self-contained SNP vm_config should not require KMS-local sev_snp config");
        assert_eq!(boot_info.tee_variant, TeeVariant::DstackAmdSevSnp);
        assert_eq!(
            boot_info.device_id,
            sha2::Sha256::digest([0xab; 64]).to_vec()
        );
    }

    #[test]
    fn build_boot_info_for_attestation_rejects_snp_mr_config_without_app_id() {
        let input = valid_snp_measurement_input();
        let measurement = compute_expected_measurement(&input).unwrap();
        let mut mr_config = valid_snp_mr_config();
        mr_config.app_id = None;
        let attestation = verified_snp_attestation_with_config(
            measurement,
            [0xab; 64],
            String::new(),
            &mr_config,
        );
        let vm_config = snp_vm_config(&input, &mr_config);
        let err = build_boot_info_for_attestation(&attestation, false, &vm_config).unwrap_err();
        assert_eq!(err.to_string(), "app_id must be 20 bytes");
    }

    fn snp_boot_info() -> BootInfo {
        let input = valid_snp_measurement_input();
        let measurement = compute_expected_measurement(&input).unwrap();
        let mr_config = valid_snp_mr_config();
        let attestation = verified_snp_attestation(measurement, [0xab; 64]);
        let vm_config = snp_vm_config(&input, &mr_config);
        build_boot_info_for_attestation(&attestation, false, &vm_config).unwrap()
    }

    #[rocket::async_test]
    async fn sev_snp_tcb_is_judged_against_governances_requirements() {
        use ra_tls::attestation::DstackVerifiedReport;
        use serde_json::json;
        use upgrade_authority::tests::{serve_with_status, webhook};

        let input = valid_snp_measurement_input();
        let measurement = compute_expected_measurement(&input).unwrap();
        // A Milan (`00a00f11`) whose TCB is all zeros, with the verdict of this
        // KMS's own list: none, met or unmet.
        let attestation = |own: &str| {
            let mut attestation = verified_snp_attestation(measurement, [0xab; 64]);
            let DstackVerifiedReport::DstackAmdSevSnp(report) = &mut attestation.report else {
                panic!("not an SEV-SNP attestation");
            };
            report.tcb_status = own.into();
            attestation
        };
        let vm_config = snp_vm_config(&input, &valid_snp_mr_config());
        let published = |cpuid: &str, bootloader: u8| {
            let requirements = json!([{
                "cpuid": cpuid, "bootloader": bootloader, "tee": 0, "snp": 0, "microcode": 0,
            }]);
            let body = json!({ "requirements": requirements.to_string() });
            (200, body.to_string())
        };
        let none = || (200, json!({ "requirements": "" }).to_string());
        let unparsable = (200, json!({ "requirements": "[{}]" }).to_string());
        let unlisted = Err("no minimum TCB is listed for CPUID 00a00f11");
        // Each case has its own backend: the list is cached per backend.
        for (own, response, expected) in [
            ("", published("00a00f11", 0), Ok("UpToDate")),
            ("", published("00a00f11", 1), Ok("OutOfDate")),
            // A report nothing can judge is refused, not called out of date.
            ("", published("00a00f12", 0), unlisted),
            ("", none(), unlisted),
            // This KMS's list covers a CPU governance does not name, and
            // gives way where it does.
            ("UpToDate", none(), Ok("UpToDate")),
            ("OutOfDate", published("00a00f12", 0), Ok("OutOfDate")),
            ("UpToDate", published("00a00f11", 1), Ok("OutOfDate")),
            ("OutOfDate", published("00a00f11", 0), Ok("UpToDate")),
            // The auth API must answer, whatever this KMS lists.
            ("UpToDate", (404, String::new()), Err("returned 404")),
            ("UpToDate", (503, String::new()), Err("returned 503")),
            ("UpToDate", unparsable, Err("missing field")),
        ] {
            let (url, server) = serve_with_status(vec![response]);
            let judged = webhook(url)
                .boot_info(&attestation(own), false, &vm_config)
                .await;
            match (judged, expected) {
                (Ok(info), Ok(status)) => assert_eq!(info.tcb_status, status),
                (Err(err), Err(reason)) => {
                    let err = format!("{err:#}");
                    assert!(err.contains(reason), "{err}");
                }
                (judged, expected) => panic!("expected {expected:?}, got {judged:?}"),
            }
            assert_eq!(server.join().unwrap()[0].0, "/sevSnpTcbRequirements");
        }

        // The dev backend publishes none and leaves the verifier's status.
        let dev = crate::config::Dev {
            gateway_app_id: String::new(),
        };
        let dev = crate::config::AuthApi::Dev { dev };
        let attestation = attestation("UpToDate");
        let info = dev.boot_info(&attestation, false, &vm_config).await;
        assert_eq!(info.unwrap().tcb_status, "UpToDate");
    }

    #[test]
    fn snp_key_release_requires_explicit_enablement() {
        let boot_info = snp_boot_info();

        let err = ensure_key_release_allowed(&boot_info, KeyReleasePolicy::default())
            .expect_err("snp boot info must not be key-release enabled by default");
        assert!(
            err.to_string()
                .contains("amd sev-snp key release is not enabled"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn snp_key_release_accepts_auth_approved_boot_info_when_enabled() {
        let boot_info = snp_boot_info();

        ensure_key_release_allowed(&boot_info, SNP_ENABLED)
            .expect("explicitly enabled SNP key release should allow auth-approved boot info");
    }

    #[test]
    fn snp_key_release_leaves_tcb_and_advisory_policy_to_auth_api() {
        let mut boot_info = snp_boot_info();

        boot_info.tcb_status = "OutOfDate".to_string();
        boot_info.advisory_ids.push("SNP-TEST-ADVISORY".to_string());
        ensure_key_release_allowed(&boot_info, SNP_ENABLED)
            .expect("TCB/advisory policy should be decided by the auth API, not this local gate");
    }

    #[test]
    fn nitro_enclave_key_release_requires_explicit_enablement() {
        let mut boot_info = snp_boot_info();
        boot_info.tee_variant = TeeVariant::DstackNitroEnclave;

        // disabled (the default) fails closed
        let err = ensure_key_release_allowed(&boot_info, KeyReleasePolicy::default())
            .expect_err("nitro enclave boot info must not be key-release enabled by default");
        assert!(
            err.to_string()
                .contains("aws nitro enclave key release is not enabled"),
            "unexpected error: {err:?}"
        );

        // explicitly enabled permits it
        ensure_key_release_allowed(&boot_info, NITRO_ENCLAVE_ENABLED)
            .expect("explicitly enabled nitro enclave key release should allow the boot info");
    }

    #[test]
    fn key_release_gates_do_not_leak_across_platforms() {
        let mut boot_info = snp_boot_info();

        // Enabling one platform must not enable another.
        boot_info.tee_variant = TeeVariant::DstackNitroEnclave;
        ensure_key_release_allowed(&boot_info, SNP_ENABLED)
            .expect_err("the SNP opt-in must not release keys to a nitro enclave");
        boot_info.tee_variant = TeeVariant::DstackAmdSevSnp;
        ensure_key_release_allowed(&boot_info, NITRO_ENCLAVE_ENABLED)
            .expect_err("the nitro enclave opt-in must not release keys to an SNP guest");

        // TDX and GCP TDX have no local gate and are unaffected by all of them.
        for variant in [TeeVariant::DstackTdx, TeeVariant::DstackGcpTdx] {
            boot_info.tee_variant = variant;
            ensure_key_release_allowed(&boot_info, KeyReleasePolicy::default())
                .expect("TDX key release has no local opt-in gate");
        }
    }

    /// An auth API that counts requests and answers them all at once, so a
    /// test can tell how many upstream calls a burst of concurrent RPCs cost.
    fn serve_concurrent_auth_api(
        body: &'static str,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let counter = counter.clone();
                std::thread::spawn(move || {
                    let mut chunk = [0u8; 4096];
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    let req_line = std::str::from_utf8(&chunk[..n]).unwrap_or("");
                    let payload = if body != AUTH_API_INFO && req_line.starts_with("GET / ") {
                        AUTH_API_INFO
                    } else {
                        counter.fetch_add(1, Ordering::SeqCst);
                        body
                    };
                    // Hold the response long enough that a burst of callers is
                    // genuinely in flight together rather than serialized.
                    std::thread::sleep(Duration::from_millis(200));
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                });
            }
        });
        (format!("http://{address}"), requests)
    }

    /// A `KmsState` backed by freshly generated root material in `cert_dir`,
    /// with its auth API pointed at `webhook_url`.
    fn kms_state(cert_dir: &Path, webhook_url: &str) -> KmsState {
        use ra_tls::rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
        use rocket::figment::{
            providers::{Format, Toml},
            Figment,
        };

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = CertRequest::builder()
            .org_name("Dstack")
            .subject("Dstack KMS CA")
            .ca_level(1)
            .key(&ca_key)
            .build()
            .self_signed()
            .unwrap();
        let keyring_dir = cert_dir.join("keyring");
        let root_dir = keyring_dir.join("epochs/0");
        fs::create_dir_all(&root_dir).unwrap();
        fs::write(root_dir.join("root-ca.key"), ca_key.serialize_pem()).unwrap();
        fs::write(root_dir.join("root-ca.crt"), ca_cert.pem()).unwrap();
        fs::write(
            root_dir.join("root-k256.key"),
            SigningKey::random(&mut rand::rngs::OsRng).to_bytes(),
        )
        .unwrap();
        fs::write(keyring_dir.join("root-epoch"), "0").unwrap();

        let overrides = format!(
            r#"
            [core]
            cert_dir = "{}"
            keyring_dir = "{}"
            attest_rpc_cert = false
            enforce_self_authorization = false

            [core.image]
            cache_dir = "{}"

            [core.auth_api]
            type = "webhook"

            [core.auth_api.webhook]
            url = "{webhook_url}"
            "#,
            cert_dir.display(),
            keyring_dir.display(),
            cert_dir.display(),
        );
        let config: KmsConfig = Figment::from(rocket::Config::default())
            .merge(Toml::string(crate::config::DEFAULT_CONFIG))
            .merge(Toml::string(&overrides))
            .focus("core")
            .extract()
            .unwrap();
        let keyring = Keyring::load(&config).unwrap();
        KmsState::new(config, keyring, ca_cert.pem()).unwrap()
    }

    #[test]
    fn sealed_env_derivation_is_separate_and_shared_with_app_keys() {
        let dir = tempfile::tempdir().unwrap();
        let state = kms_state(dir.path(), "http://127.0.0.1:1");
        let root = state.epoch_root(0).unwrap();
        let app = [1; 20];
        let sealed = derive_sealed_env_key(root, &app, 0, 1).unwrap();
        let app_keys = derive_app_keys(root, &app, &[2; 20], 0).unwrap();
        assert_eq!(sealed.as_slice(), app_keys.sealed_env_key);
        assert_eq!(
            derive_sealed_env_key(root, &app, 0, 2).unwrap().as_slice(),
            app_keys.sealed_env_xwing_key
        );
        assert_ne!(app_keys.sealed_env_key, app_keys.sealed_env_xwing_key);
        assert_ne!(sealed.as_slice(), app_keys.env_crypt_key);
        assert_ne!(sealed.as_slice(), app_keys.disk_crypt_key);
        assert_ne!(sealed, derive_sealed_env_key(root, &[3; 20], 0, 1).unwrap());
        assert!(derive_sealed_env_key(root, &[1; 19], 0, 1).is_err());
    }

    #[test]
    fn app_epoch_derivation_is_separate_and_epoch_zero_is_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let state = kms_state(dir.path(), "http://127.0.0.1:1");
        let root = state.epoch_root(0).unwrap();
        let app = [1; 20];
        let instance = [2; 20];
        let zero = derive_app_keys(root, &app, &instance, 0).unwrap();
        assert_eq!(
            zero.disk_crypt_key,
            kdf::derive_dh_secret(&root.ca.key, &[&app, &instance, b"app-disk-crypt-key"]).unwrap()
        );
        assert_eq!(
            zero.env_crypt_key,
            x25519_dalek::StaticSecret::from(
                kdf::derive_dh_secret(&root.ca.key, &[&app, b"env-encrypt-key"]).unwrap()
            )
            .to_bytes()
        );
        for epoch in [1, 2, u32::MAX] {
            let rotated = derive_app_keys(root, &app, &instance, epoch).unwrap();
            let again = derive_app_keys(root, &app, &instance, epoch).unwrap();
            assert_eq!(rotated.disk_crypt_key, again.disk_crypt_key);
            assert_ne!(zero.disk_crypt_key, rotated.disk_crypt_key);
            assert_ne!(zero.env_crypt_key, rotated.env_crypt_key);
            assert_ne!(zero.sealed_env_key, rotated.sealed_env_key);
            assert_ne!(zero.sealed_env_xwing_key, rotated.sealed_env_xwing_key);
            assert_ne!(zero.k256_key, rotated.k256_key);
        }
        assert_ne!(
            derive_app_keys(root, &app, &instance, 1).unwrap().k256_key,
            derive_app_keys(root, &app, &instance, 2).unwrap().k256_key
        );
    }

    /// The keyring in `config.keyring_dir` (key format v1) with a second root
    /// epoch, of key format v2, appended.
    fn rotated_keyring(config: &KmsConfig) -> Keyring {
        let mut keyring = Keyring::load(config).unwrap();
        let secret = RootSecret::from_seed(RootSeed::generate()).unwrap();
        let cert = CertRequest::builder()
            .key(&secret.ca_key)
            .subject("Root epoch 1")
            .ca_level(1)
            .build()
            .self_signed()
            .unwrap();
        keyring.roots.push(RootKeys {
            ca: CaCert::from_parts(secret.ca_key, cert),
            k256: secret.k256,
            seed: secret.seed,
            attestation: Vec::new(),
        });
        keyring.chain_hashes =
            root_chain_hashes(keyring.roots.iter().map(|root| (&root.ca.key, &root.k256)));
        keyring
    }

    #[rocket::async_test]
    async fn authorization_selects_epochs_without_a_serving_epoch_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let initial = kms_state(dir.path(), "http://127.0.0.1:1");
        let keyring = rotated_keyring(&initial.config);
        let state = KmsState::new(
            initial.config.clone(),
            keyring,
            initial.keyring.roots[0].ca.pem_cert.clone(),
        )
        .unwrap();
        let result = |epoch: u32| AuthorizationResult {
            authorized: true,
            rejection_reason: String::new(),
            gateway_app_id: String::new(),
            current_root_epoch: epoch,
            current_app_epoch: 0,
            current_root_epoch_hash: hex::encode(state.keyring.chain_hashes[epoch as usize]),
            latest_root_epoch: epoch,
            latest_root_epoch_hash: hex::encode(state.keyring.chain_hashes[epoch as usize]),
        };
        assert_eq!(state.authorized_epoch(&result(0), None).unwrap(), 0);
        assert!(state.authorized_epoch(&result(0), Some(1)).is_err());
        assert_eq!(state.authorized_epoch(&result(1), None).unwrap(), 1);
        assert_eq!(state.authorized_epoch(&result(1), Some(0)).unwrap(), 0);
        assert_eq!(state.authorized_epoch(&result(1), Some(1)).unwrap(), 1);
        assert!(state.authorized_epoch(&result(1), Some(u32::MAX)).is_err());
        // Key selection already follows epoch 1; only the TLS listener needs refreshing.
        assert!(state.ensure_rpc_ca(1).is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(10), state.restart_requested())
                .await
                .is_ok()
        );
        assert_eq!(state.rpc_ca_pubkey, initial.rpc_ca_pubkey);

        let mut rejected = result(1);
        rejected.authorized = false;
        rejected.rejection_reason = "Policy denied".into();
        assert!(state.authorized_epoch(&rejected, Some(0)).is_err());
        rejected.authorized = true;
        for hash in [
            "invalid".into(),
            hex::encode([0; 32]),
            hex::encode([0x55; 32]),
        ] {
            rejected.current_root_epoch_hash = hash;
            assert!(state.authorized_epoch(&rejected, None).is_err());
        }
        // A rejection is reported even when the epoch fields do not match.
        rejected.authorized = false;
        let err = state.authorized_epoch(&rejected, None).unwrap_err();
        assert!(err.to_string().contains("Policy denied"), "{err}");
        let mut missing = result(1);
        missing.current_root_epoch = u32::MAX;
        assert!(state.authorized_epoch(&missing, Some(0)).is_err());
        assert!(state.epoch_root(u32::MAX).is_err());
    }

    const AUTH_API_INFO: &str = r#"{"status":"ok","kmsContractAddr":"0xkms","ethRpcUrl":"https://rpc.example","gatewayAppId":"0xgateway","chainId":1,"appImplementation":"0ximpl"}"#;

    #[rocket::async_test]
    async fn self_authorization_cache_cannot_authorize_a_different_operation() {
        use upgrade_authority::tests::{boot_info, serve};
        let dir = tempfile::tempdir().unwrap();
        let initial = kms_state(dir.path(), "http://127.0.0.1:1");
        let response = |allowed| {
            serde_json::json!({
                "authorized": allowed, "rejectionReason": "export denied", "gatewayAppId": "",
                "currentRootEpoch": 0, "currentAppEpoch": 0,
                "currentRootEpochHash": hex::encode(initial.keyring.chain_hashes[0]),
                "latestRootEpoch": 0,
                "latestRootEpochHash": hex::encode(initial.keyring.chain_hashes[0]),
            })
            .to_string()
        };
        let (url, server) = serve(vec![response(true), response(false)]);
        let mut config = initial.config.clone();
        config.enforce_self_authorization = true;
        config.auth_api = upgrade_authority::tests::webhook(url);
        let keyring = Keyring::load(&config).unwrap();
        let state = KmsState::new(
            config,
            keyring,
            initial.epoch_root(0).unwrap().ca.pem_cert.clone(),
        )
        .unwrap();
        state.self_boot_info.insert((), boot_info(1)).await;
        let handler = RpcHandler {
            state,
            attestation: Default::default(),
            remote_endpoint: None,
        };
        assert_eq!(
            handler
                .ensure_self_allowed(Operation::KmsServe)
                .await
                .unwrap(),
            0
        );
        let denied = handler
            .ensure_self_allowed(Operation::KmsExportKeys)
            .await
            .unwrap_err();
        assert_eq!(
            ra_rpc::code_of(&denied),
            Some(CODE_UNAVAILABLE),
            "{denied:#}"
        );
        assert_eq!(
            handler
                .ensure_self_allowed(Operation::KmsServe)
                .await
                .unwrap(),
            0
        );
        let requests = server.join().unwrap();
        assert_eq!(requests[0].1["operation"], "kms_serve");
        assert_eq!(requests[1].1["operation"], "kms_export_keys");
    }

    /// An SNP caller, which skips the OS image download in the attestation policy.
    fn snp_caller() -> (VerifiedAttestation, String) {
        let input = valid_snp_measurement_input();
        let measurement = compute_expected_measurement(&input).unwrap();
        let mr_config = valid_snp_mr_config();
        let vm_config = snp_vm_config(&input, &mr_config);
        let attestation = verified_snp_attestation_with_config(
            measurement,
            [0xab; 64],
            vm_config.clone(),
            &mr_config,
        );
        (attestation, vm_config)
    }

    fn auth_answer(state: &KmsState, allowed: bool) -> String {
        epoch_answer(&state.keyring, allowed, 0, 0)
    }

    fn epoch_answer(keyring: &Keyring, allowed: bool, root_epoch: u32, app_epoch: u32) -> String {
        let hash = hex::encode(keyring.chain_hashes[root_epoch as usize]);
        serde_json::json!({
            "authorized": allowed, "rejectionReason": "denied", "gatewayAppId": "",
            "currentRootEpoch": root_epoch, "currentAppEpoch": app_epoch,
            "currentRootEpochHash": hash,
            "latestRootEpoch": root_epoch, "latestRootEpochHash": hash,
        })
        .to_string()
    }

    /// Wait for the auth API requests; a missing request fails instead of hanging.
    fn auth_requests(
        server: std::thread::JoinHandle<Vec<(String, serde_json::Value)>>,
    ) -> Vec<(String, serde_json::Value)> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(server.join().unwrap()));
        rx.recv_timeout(Duration::from_secs(5))
            .expect("an expected auth API request was not made")
    }

    #[derive(Clone, Copy)]
    struct HandoverCase {
        snp_key_release: bool,
        public_key_handover: bool,
        admin: bool,
    }

    const ALLOWED_HANDOVER: HandoverCase = HandoverCase {
        snp_key_release: true,
        public_key_handover: true,
        admin: false,
    };

    /// Run one handover with the auth API answering `answers` (self check, then
    /// caller check), and return its
    /// result with the requests the auth API received.
    async fn handover(
        case: HandoverCase,
        answers: &[bool],
    ) -> (
        Result<KmsKeyResponse>,
        Vec<(String, serde_json::Value)>,
        String,
    ) {
        use upgrade_authority::tests::{boot_info, serve, webhook};
        let dir = tempfile::tempdir().unwrap();
        let initial = kms_state(dir.path(), "http://127.0.0.1:1");
        let answers: Vec<_> = answers
            .iter()
            .map(|allowed| auth_answer(&initial, *allowed))
            .collect();
        let (url, server) = serve(answers);
        let mut config = initial.config.clone();
        config.enforce_self_authorization = true;
        config.auth_api = webhook(url);
        config.sev_snp_key_release = case.snp_key_release;
        config.onboard.public_key_handover = case.public_key_handover;
        let keyring = Keyring::load(&config).unwrap();
        let state = KmsState::new(
            config,
            keyring,
            initial.epoch_root(0).unwrap().ca.pem_cert.clone(),
        )
        .unwrap();
        state.self_boot_info.insert((), boot_info(1)).await;
        let (attestation, vm_config) = snp_caller();
        let handler = RpcHandler {
            state: state.clone(),
            attestation: ClientAttestation::from_verified(attestation),
            remote_endpoint: None,
        };
        let request = GetKmsKeyRequest {
            vm_config,
            ..Default::default()
        };
        let result = if case.admin {
            handler
                .handover_keys(KeyRelease::AdminHandover, request)
                .await
        } else {
            handler.get_kms_key(request).await
        };
        (
            result,
            auth_requests(server),
            state.metrics().render_prometheus(),
        )
    }

    #[rocket::async_test]
    async fn handover_runs_every_authorization_check() {
        let (result, requests, metrics) = handover(ALLOWED_HANDOVER, &[true, true]).await;
        assert_eq!(result.unwrap().keys.len(), 1);
        let [(self_route, self_check), (caller_route, caller_check)] = &requests[..] else {
            panic!("unexpected auth API requests: {requests:?}");
        };
        assert_eq!(self_route, "/authorizeKms");
        assert_eq!(self_check["operation"], "kms_export_keys");
        assert!(self_check.get("requestedRootEpoch").is_none());
        assert_eq!(self_check["appId"], hex::encode([4; 20]));
        assert_eq!(caller_route, "/authorizeKms");
        assert_eq!(caller_check["operation"], "kms_import_keys");
        assert_eq!(caller_check["requestedRootEpoch"], 0);
        assert_eq!(caller_check["appId"], hex::encode([0x11; 20]));
        // Judged against the list the auth API publishes: the verifier's own status is empty.
        assert_eq!(caller_check["tcbStatus"], "UpToDate");
        assert!(metrics.contains(&key_releases("rpc", 1)), "{metrics}");
        assert!(metrics.contains(&key_releases("admin", 0)), "{metrics}");

        let admin = HandoverCase {
            admin: true,
            public_key_handover: false,
            ..ALLOWED_HANDOVER
        };
        let (result, requests, metrics) = handover(admin, &[true, true]).await;
        assert!(result.is_ok());
        assert_eq!(requests.len(), 2);
        assert!(metrics.contains(&key_releases("admin", 1)), "{metrics}");
        assert!(metrics.contains(&key_releases("rpc", 0)), "{metrics}");
    }

    fn key_releases(listener: &str, count: u64) -> String {
        format!(
            "dstack_kms_key_releases_total{{listener=\"{listener}\",operation=\"kms_export_keys\"}} {count}\n"
        )
    }

    #[rocket::async_test]
    async fn handover_is_refused_when_any_check_denies() {
        let (result, requests, metrics) = handover(ALLOWED_HANDOVER, &[false]).await;
        assert!(format!("{:#}", result.unwrap_err()).contains("KMS self authorization failed"));
        assert_eq!(requests[0].1["operation"], "kms_export_keys");
        // A refused handover releases nothing and is not counted.
        assert!(metrics.contains(&key_releases("rpc", 0)), "{metrics}");

        for admin in [false, true] {
            let case = HandoverCase {
                admin,
                ..ALLOWED_HANDOVER
            };
            let (result, requests, metrics) = handover(case, &[true, false]).await;
            assert!(result.is_err());
            assert_eq!(requests[1].1["operation"], "kms_import_keys");
            let listener = if admin { "admin" } else { "rpc" };
            assert!(metrics.contains(&key_releases(listener, 0)), "{metrics}");

            let case = HandoverCase {
                snp_key_release: false,
                admin,
                ..ALLOWED_HANDOVER
            };
            let (result, _, _) = handover(case, &[true, true]).await;
            let err = format!("{:#}", result.unwrap_err());
            assert!(err.contains("sev-snp key release is not enabled"), "{err}");
        }

        let public_disabled = HandoverCase {
            public_key_handover: false,
            ..ALLOWED_HANDOVER
        };
        let (result, requests, _) = handover(public_disabled, &[]).await;
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.contains("public KMS key handover is disabled"), "{err}");
        assert!(requests.is_empty());
    }

    #[rocket::async_test]
    async fn handover_recipient_requires_the_source_to_be_allowed_to_export() {
        use upgrade_authority::tests::{serve, webhook};
        let dir = tempfile::tempdir().unwrap();
        let state = kms_state(dir.path(), "http://127.0.0.1:1");
        let (attestation, _) = snp_caller();
        for allowed in [true, false] {
            let (url, server) = serve(vec![auth_answer(&state, allowed)]);
            let mut config = state.config.clone();
            config.auth_api = webhook(url);
            let result = upgrade_authority::ensure_kms_allowed(&config, &attestation, 2).await;
            assert_eq!(result.is_ok(), allowed);
            let requests = auth_requests(server);
            let [(route, check)] = &requests[..] else {
                panic!("unexpected auth API requests: {requests:?}");
            };
            assert_eq!(route, "/authorizeKms");
            assert_eq!(check["operation"], "kms_export_keys");
            assert_eq!(check["requestedRootEpoch"], 2);
        }
    }

    type AuthRequests = std::thread::JoinHandle<Vec<(String, serde_json::Value)>>;

    /// A KMS holding root epochs 0 and 1 and serving 1, with self authorization
    /// enforced. Its auth API reports root epoch 1 and app epoch 1 as current
    /// and answers `allowed` to each request in turn (self check first).
    async fn rotated_kms(
        dir: &Path,
        allowed: &[bool],
        configure: impl FnOnce(&mut KmsConfig),
    ) -> (KmsState, AuthRequests) {
        use upgrade_authority::tests::{boot_info, serve, webhook};
        let initial = kms_state(dir, "http://127.0.0.1:1");
        let keyring = rotated_keyring(&initial.config);
        let answers = allowed
            .iter()
            .map(|allowed| epoch_answer(&keyring, *allowed, 1, 1))
            .collect();
        let (url, server) = serve(answers);
        let mut config = initial.config.clone();
        config.enforce_self_authorization = true;
        config.auth_api = webhook(url);
        configure(&mut config);
        let rpc_ca = keyring.roots[1].ca.pem_cert.clone();
        let state = KmsState::new(config, keyring, rpc_ca).unwrap();
        state.self_boot_info.insert((), boot_info(1)).await;
        (state, server)
    }

    fn released(metrics: &str, operation: &str, count: u64) -> bool {
        metrics.contains(&format!(
            "dstack_kms_key_releases_total{{listener=\"rpc\",operation=\"{operation}\"}} {count}\n"
        ))
    }

    /// Request an app key from a [`rotated_kms`] as an SNP caller, or anonymously.
    async fn rotated_app_key(
        allowed: &[bool],
        attested: bool,
        root_epoch: Option<u32>,
        app_epoch: Option<u32>,
        app_key_seed: bool,
    ) -> (
        Result<AppKeyResponse>,
        Vec<(String, serde_json::Value)>,
        KmsState,
        BootInfo,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let (state, server) = rotated_kms(dir.path(), allowed, |config| {
            config.sev_snp_key_release = true
        })
        .await;
        let (attestation, vm_config) = snp_caller();
        let boot_info = build_boot_info_for_attestation(&attestation, false, &vm_config).unwrap();
        let handler = RpcHandler {
            state: state.clone(),
            attestation: if attested {
                ClientAttestation::from_verified(attestation)
            } else {
                ClientAttestation::default()
            },
            remote_endpoint: None,
        };
        let result = handler
            .get_app_key(GetAppKeyRequest {
                api_version: 1,
                vm_config,
                root_epoch,
                app_epoch,
                app_key_seed,
                ..Default::default()
            })
            .await;
        (result, auth_requests(server), state, boot_info)
    }

    #[rocket::async_test]
    async fn get_app_key_derives_from_the_requested_epochs_after_rotation() {
        for (requested_root, requested_app, root_epoch, app_epoch) in [
            (None, None, 1, 1),
            (Some(0), Some(0), 0, 0),
            (Some(0), Some(1), 0, 1),
            (Some(1), Some(0), 1, 0),
        ] {
            let (result, requests, state, caller) =
                rotated_app_key(&[true, true], true, requested_root, requested_app, true).await;
            let response = result.unwrap();
            assert_eq!(
                (response.root_epoch, response.app_epoch),
                (root_epoch, app_epoch)
            );
            let root = state.epoch_root(root_epoch).unwrap();
            assert_eq!(response.ca_cert, root.ca.pem_cert);
            let expected =
                derive_app_keys(root, &caller.app_id, &caller.instance_id, app_epoch).unwrap();
            assert_eq!(response.disk_crypt_key, expected.disk_crypt_key);
            assert_eq!(response.sealed_env_key, expected.sealed_env_key);
            assert_eq!(response.sealed_env_xwing_key, expected.sealed_env_xwing_key);
            assert_eq!(response.k256_key, expected.k256_key);
            assert_eq!(response.app_key_seed, expected.app_key_seed);
            assert_eq!(response.app_key_seed.is_empty(), root_epoch == 0);

            let [(_, self_check), (route, check)] = &requests[..] else {
                panic!("unexpected auth API requests: {requests:?}");
            };
            assert_eq!(self_check["operation"], "kms_serve");
            assert_eq!(route, "/authorizeApp");
            assert_eq!(check["operation"], "app_get_key");
            assert_eq!(check["tcbStatus"], "UpToDate");
            assert_eq!(
                check.get("requestedRootEpoch"),
                requested_root.map(Into::into).as_ref()
            );
            assert_eq!(
                check.get("requestedAppEpoch"),
                requested_app.map(Into::into).as_ref()
            );
            let metrics = state.metrics().render_prometheus();
            assert!(released(&metrics, "app_get_key", 1), "{metrics}");
        }
    }

    #[rocket::async_test]
    async fn key_format_v2_is_served_only_to_guests_taking_the_app_key_seed() {
        let (result, ..) = rotated_app_key(&[true, true], true, None, None, false).await;
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.contains("key format v2"), "{err}");

        let (result, ..) = rotated_app_key(&[true, true], true, Some(0), None, false).await;
        assert!(result.unwrap().app_key_seed.is_empty());
    }

    #[rocket::async_test]
    async fn get_app_key_fails_unless_the_request_is_authorized() {
        let (result, requests, state, _) =
            rotated_app_key(&[true, false], true, None, None, true).await;
        let err = format!("{:#}", result.unwrap_err());
        assert!(
            err.contains("App not allowed") && err.contains("denied"),
            "{err}"
        );
        assert_eq!(requests.len(), 2);
        let metrics = state.metrics().render_prometheus();
        assert!(released(&metrics, "app_get_key", 0), "{metrics}");

        // A backend that authorizes an epoch it reports as inactive is not trusted.
        let (result, _, _, _) = rotated_app_key(&[true, true], true, None, Some(2), true).await;
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.contains("requested app epoch is not active"), "{err}");
        let (result, _, _, _) = rotated_app_key(&[true, true], true, Some(2), None, true).await;
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.contains("root epoch 2 is not active"), "{err}");

        // An anonymous caller is refused before the KMS reaches its backend.
        let (result, requests, _, _) = rotated_app_key(&[], false, None, None, true).await;
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.contains("No attestation provided"), "{err}");
        assert!(requests.is_empty());
    }

    fn pem_public_key(pem: &str) -> Vec<u8> {
        let (_, pem) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
        pem.parse_x509().unwrap().public_key().raw.to_vec()
    }

    /// Sign a certificate on a [`rotated_kms`] for a mock nitro enclave app.
    async fn rotated_sign_cert(
        allowed: &[bool],
    ) -> (
        Result<SignCertResponse>,
        Vec<(String, serde_json::Value)>,
        KmsState,
    ) {
        use ra_tls::attestation::{
            Attestation, AttestationQuote, AttestationVerifierConfig, DstackNitroQuote,
            QuoteContentType, RootCaPaths,
        };
        let dir = tempfile::tempdir().unwrap();
        let attester = mock_attestation::nsm::NsmGenerator::new().unwrap();
        let attestation_root = dir.path().join("nitro-root.pem");
        fs::write(&attestation_root, attester.root_ca_pem()).unwrap();
        let (state, server) = rotated_kms(dir.path(), allowed, |config| {
            config.nitro_enclave_key_release = true;
            config.attestation = AttestationVerifierConfig {
                insecure_allow_external_trust_anchors: true,
                root_ca: RootCaPaths {
                    aws_nitro_enclave: Some(attestation_root),
                    ..Default::default()
                },
                ..Default::default()
            };
        })
        .await;

        let key = KeyPair::generate_for(&ra_tls::rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let pubkey = key.public_key_der();
        let report_data = QuoteContentType::RaTlsCert.to_report_data(&pubkey);
        let pcrs: BTreeMap<u16, Vec<u8>> = [0, 1, 2, 4]
            .into_iter()
            .map(|i| (i, vec![i as u8 + 1; 48]))
            .collect();
        let os_image_hash = sha256_chunks(&[&pcrs[&0], &pcrs[&1], &pcrs[&2]]);
        let attestation = Attestation {
            quote: AttestationQuote::DstackNitroEnclave(DstackNitroQuote {
                nsm_quote: attester.attest_with_pcrs(&report_data, pcrs).unwrap(),
            }),
            runtime_events: vec![runtime_event("app-id", vec![0x22; 20])],
            report_data,
            config: String::new(),
            report: (),
        }
        .into_versioned();
        let vm_config =
            serde_json::json!({ "os_image_hash": hex::encode(os_image_hash) }).to_string();
        let (_, request) = cert_request(&key, attestation, vm_config);
        let result = RpcHandler {
            state: state.clone(),
            attestation: Default::default(),
            remote_endpoint: None,
        }
        .sign_cert(request)
        .await;
        (result, auth_requests(server), state)
    }

    #[rocket::async_test]
    async fn sign_cert_issues_from_the_current_epochs_after_rotation() {
        let (result, requests, state) = rotated_sign_cert(&[true, true]).await;
        let chain = result.unwrap().certificate_chain;
        let root = state.epoch_root(1).unwrap();
        assert_eq!(chain[2], root.ca.pem_cert);
        let seed = root.seed.as_ref().unwrap();
        let app_ca_key = seed.app(&[0x22; 20], 1).unwrap().ca_key().unwrap();
        assert_eq!(pem_public_key(&chain[1]), app_ca_key.public_key_der());
        assert_eq!(leaf_app_epoch(&chain[0]), Some(1));

        let [(_, self_check), (route, check)] = &requests[..] else {
            panic!("unexpected auth API requests: {requests:?}");
        };
        assert_eq!(self_check["operation"], "kms_serve");
        assert_eq!(route, "/authorizeApp");
        assert_eq!(check["operation"], "app_get_cert");
        assert!(check.get("requestedRootEpoch").is_none());
        assert!(check.get("requestedAppEpoch").is_none());
        let metrics = state.metrics().render_prometheus();
        assert!(released(&metrics, "app_get_cert", 1), "{metrics}");
    }

    fn cert_request(
        key: &KeyPair,
        attestation: ra_tls::attestation::VersionedAttestation,
        vm_config: String,
    ) -> (CertSigningRequestV2, SignCertRequest) {
        use ra_tls::cert::{CertConfigV2, Csr};
        let csr = CertSigningRequestV2 {
            confirm: "please sign cert:".into(),
            pubkey: key.public_key_der(),
            config: CertConfigV2 {
                org_name: None,
                subject: "app.test".into(),
                subject_alt_names: vec![],
                usage_server_auth: true,
                usage_client_auth: false,
                ext_quote: false,
                ext_app_info: false,
                not_before: None,
                not_after: None,
            },
            attestation,
        };
        let request = SignCertRequest {
            api_version: 2,
            signature: csr.signed_by(key).unwrap(),
            csr: csr.to_vec(),
            vm_config,
            ..Default::default()
        };
        (csr, request)
    }

    /// Sign a certificate for a verified SNP caller whose MrConfigV3 binds
    /// `app_epoch`, while the auth API reports root and app epoch 1 as current.
    async fn snp_sign_cert(
        allowed: bool,
        app_epoch: Option<u32>,
    ) -> (
        Result<SignCertResponse>,
        Vec<(String, serde_json::Value)>,
        KmsState,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let (state, server) = rotated_kms(dir.path(), &[allowed], |config| {
            config.sev_snp_key_release = true
        })
        .await;
        let input = valid_snp_measurement_input();
        let mr_config = valid_snp_mr_config().with_app_epoch(app_epoch);
        let vm_config = snp_vm_config(&input, &mr_config);
        let measurement = compute_expected_measurement(&input).unwrap();
        let mut attestation = verified_snp_attestation_with_config(
            measurement,
            [0xab; 64],
            vm_config.clone(),
            &mr_config,
        );
        // The certificate carries app info decoded from the raw report.
        let ra_tls::attestation::AttestationQuote::DstackAmdSevSnp(quote) = &mut attestation.quote
        else {
            unreachable!();
        };
        quote.report = mock_attestation::sev_snp::SevSnpGenerator::new()
            .unwrap()
            .attest_with_measurement(
                attestation.report_data,
                mr_config.to_snp_host_data(),
                measurement,
            )
            .unwrap()
            .report;
        let unverified = ra_tls::attestation::Attestation {
            quote: attestation.quote.clone(),
            runtime_events: vec![],
            report_data: attestation.report_data,
            config: attestation.config.clone(),
            report: (),
        }
        .into_versioned();
        let key = KeyPair::generate_for(&ra_tls::rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let (csr, request) = cert_request(&key, unverified, vm_config);
        let handler = RpcHandler {
            state: state.clone(),
            attestation: Default::default(),
            remote_endpoint: None,
        };
        let result = handler
            .sign_attested_csr(&csr, &attestation, &request, false)
            .await;
        (result, auth_requests(server), state)
    }

    #[rocket::async_test]
    async fn sign_cert_issues_from_the_measured_app_epoch() {
        let (result, requests, state) = snp_sign_cert(true, Some(0)).await;
        let chain = result.unwrap().certificate_chain;
        let seed = state.epoch_root(1).unwrap().seed.clone().unwrap();
        let app_ca_key = seed.app(&[0x11; 20], 0).unwrap().ca_key().unwrap();
        assert_eq!(pem_public_key(&chain[1]), app_ca_key.public_key_der());
        assert_eq!(leaf_app_epoch(&chain[0]), Some(0));
        let [(route, check)] = &requests[..] else {
            panic!("unexpected auth API requests: {requests:?}");
        };
        assert_eq!(route, "/authorizeApp");
        assert_eq!(check["requestedAppEpoch"], 0);

        // The backend denies a measured epoch whose policy row was revoked.
        let (result, requests, _) = snp_sign_cert(false, Some(0)).await;
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.contains("Authorization denied"), "{err}");
        assert_eq!(requests[0].1["requestedAppEpoch"], 0);

        // A measured epoch beyond the current one is refused.
        let (result, _, _) = snp_sign_cert(true, Some(2)).await;
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.contains("requested app epoch is not active"), "{err}");
    }

    fn leaf_app_epoch(pem: &str) -> Option<u32> {
        use ra_tls::traits::CertExt;
        let (_, pem) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
        pem.parse_x509().unwrap().get_app_epoch().unwrap()
    }

    #[rocket::async_test]
    async fn sign_cert_fails_when_the_backend_rejects_the_app() {
        let (result, requests, state) = rotated_sign_cert(&[true, false]).await;
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.contains("Authorization denied: denied"), "{err}");
        assert_eq!(requests.len(), 2);
        let metrics = state.metrics().render_prometheus();
        assert!(released(&metrics, "app_get_cert", 0), "{metrics}");

        let (result, requests, _) = rotated_sign_cert(&[false]).await;
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.contains("KMS self authorization failed"), "{err}");
        assert_eq!(requests.len(), 1);
    }

    #[rocket::async_test]
    async fn sign_cert_rejects_a_bad_signature_before_the_auth_api() {
        let dir = tempfile::tempdir().unwrap();
        let (url, requests) = serve_concurrent_auth_api(AUTH_API_INFO);
        let initial = kms_state(dir.path(), &url);
        let mut config = initial.config.clone();
        config.enforce_self_authorization = true;
        let rpc_ca = initial.rpc_listener_root().unwrap().ca.pem_cert.clone();
        let keyring = Keyring::load(&config).unwrap();
        let state = KmsState::new(config, keyring, rpc_ca).unwrap();
        let key = KeyPair::generate_for(&ra_tls::rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let dummy = ra_tls::attestation::Attestation {
            quote: ra_tls::attestation::AttestationQuote::DstackTdx(
                ra_tls::attestation::TdxQuote {
                    quote: vec![],
                    event_log: vec![],
                },
            ),
            runtime_events: vec![],
            report_data: [0; 64],
            config: String::new(),
            report: (),
        }
        .into_versioned();
        let (_, mut request) = cert_request(&key, dummy, String::new());
        request.signature[0] ^= 0xff;
        let result = RpcHandler {
            state,
            attestation: Default::default(),
            remote_endpoint: None,
        }
        .sign_cert(request)
        .await;
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.contains("Failed to verify csr signature"), "{err}");
        assert_eq!(
            requests.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a bad CSR must not reach the auth API"
        );
    }

    /// Fetch an env public key while the auth API answers the app epoch query
    /// with `status` and `body`.
    async fn env_pub_key(sealed: bool, status: u16, body: &'static str) -> Result<()> {
        let (url, server) =
            upgrade_authority::tests::serve_with_status(vec![(200, AUTH_API_INFO), (status, body)]);
        let dir = tempfile::tempdir().unwrap();
        let handler = RpcHandler {
            state: kms_state(dir.path(), &url),
            attestation: Default::default(),
            remote_endpoint: None,
        };
        let app_id = vec![0x11; 20];
        let result = if sealed {
            handler
                .get_sealed_env_pub_key(SealedEnvPubKeyRequest {
                    app_id,
                    app_epoch: None,
                })
                .await
                .map(drop)
        } else {
            handler
                .get_app_env_encrypt_pub_key(AppId { app_id })
                .await
                .map(drop)
        };
        let requests = auth_requests(server);
        let app_path = format!("/app/0x{}", "11".repeat(20));
        assert_eq!(requests[1].0, app_path);
        result
    }

    #[rocket::async_test]
    async fn env_public_keys_require_the_backend_to_report_the_app_epoch() {
        for sealed in [false, true] {
            for (status, body) in [
                (404, r#"{"error":"unknown app"}"#),
                (503, r#"{"error":"authorization backend unavailable"}"#),
                (500, r#"{"status":"error"}"#),
            ] {
                let err = env_pub_key(sealed, status, body).await.unwrap_err();
                assert!(format!("{err:#}").contains(&status.to_string()), "{err:#}");
            }
            // A legacy app at epoch zero still gets its key.
            env_pub_key(sealed, 200, r#"{"currentAppEpoch":0}"#)
                .await
                .unwrap();
        }
    }

    #[rocket::async_test]
    async fn env_public_keys_at_a_rotated_app_epoch() {
        let err = env_pub_key(false, 200, r#"{"currentAppEpoch":1}"#)
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("must use GetSealedEnvPubKey"),
            "{err:#}"
        );

        let (url, server) =
            upgrade_authority::tests::serve(vec![AUTH_API_INFO, r#"{"currentAppEpoch":1}"#]);
        let dir = tempfile::tempdir().unwrap();
        let state = kms_state(dir.path(), &url);
        let app_id = [0x11; 20];
        let response = RpcHandler {
            state: state.clone(),
            attestation: Default::default(),
            remote_endpoint: None,
        }
        .get_sealed_env_pub_key(SealedEnvPubKeyRequest {
            app_id: app_id.to_vec(),
            app_epoch: None,
        })
        .await
        .unwrap();
        auth_requests(server);
        assert_eq!((response.root_epoch, response.app_epoch), (0, 1));
        let root = state.epoch_root(0).unwrap();
        let secret = derive_sealed_env_key(root, &app_id, 1, 1).unwrap();
        assert_ne!(secret, derive_sealed_env_key(root, &app_id, 0, 1).unwrap());
        let public_key =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(secret)).to_bytes();
        assert_eq!(response.public_key, public_key);
        let message = [
            &0u32.to_be_bytes()[..],
            &1u32.to_be_bytes(),
            &public_key,
            &response.timestamp.to_be_bytes(),
        ]
        .concat();
        let signature = sign_message(
            &root.k256,
            b"dstack-sealed-env-pubkey-v1",
            &app_id,
            &message,
        )
        .unwrap();
        // The recoverable signature is deterministic (RFC 6979).
        assert_eq!(response.signature, signature);

        let xwing_public_key =
            sealed_env_xwing_public_key(&derive_sealed_env_key(root, &app_id, 1, 2).unwrap())
                .unwrap();
        assert_eq!(xwing_public_key.len(), 1216);
        assert_eq!(response.xwing_public_key, xwing_public_key);
        let message = [
            &0u32.to_be_bytes()[..],
            &1u32.to_be_bytes(),
            &xwing_public_key,
            &response.timestamp.to_be_bytes(),
        ]
        .concat();
        let signature = sign_message(
            &root.k256,
            b"dstack-sealed-env-pubkey-v2",
            &app_id,
            &message,
        )
        .unwrap();
        assert_eq!(response.xwing_signature, signature);
    }

    #[rocket::async_test]
    async fn sealed_env_pub_key_at_an_older_app_epoch() {
        let request = |app_epoch| async move {
            let (url, server) =
                upgrade_authority::tests::serve(vec![AUTH_API_INFO, r#"{"currentAppEpoch":1}"#]);
            let dir = tempfile::tempdir().unwrap();
            let state = kms_state(dir.path(), &url);
            let result = RpcHandler {
                state: state.clone(),
                attestation: Default::default(),
                remote_endpoint: None,
            }
            .get_sealed_env_pub_key(SealedEnvPubKeyRequest {
                app_id: vec![0x11; 20],
                app_epoch,
            })
            .await;
            auth_requests(server);
            (result, state)
        };
        let (response, state) = request(Some(0)).await;
        let response = response.unwrap();
        assert_eq!(response.app_epoch, 0);
        let root = state.epoch_root(0).unwrap();
        let secret = derive_sealed_env_key(root, &[0x11; 20], 0, 1).unwrap();
        let public_key =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(secret)).to_bytes();
        assert_eq!(response.public_key, public_key);
        let message = [
            &0u32.to_be_bytes()[..],
            &0u32.to_be_bytes(),
            &public_key,
            &response.timestamp.to_be_bytes(),
        ]
        .concat();
        let signature = |prefix: &[u8]| sign_message(&root.k256, prefix, &[0x11; 20], &message);
        assert_eq!(
            response.signature,
            signature(b"dstack-sealed-env-pubkey-historical-v1").unwrap()
        );
        assert_ne!(
            response.signature,
            signature(b"dstack-sealed-env-pubkey-v1").unwrap()
        );
        let xwing_public_key =
            sealed_env_xwing_public_key(&derive_sealed_env_key(root, &[0x11; 20], 0, 2).unwrap())
                .unwrap();
        assert_eq!(response.xwing_public_key, xwing_public_key);
        let message = [
            &0u32.to_be_bytes()[..],
            &0u32.to_be_bytes(),
            &xwing_public_key,
            &response.timestamp.to_be_bytes(),
        ]
        .concat();
        assert_eq!(
            response.xwing_signature,
            sign_message(
                &root.k256,
                b"dstack-sealed-env-pubkey-historical-v2",
                &[0x11; 20],
                &message
            )
            .unwrap()
        );

        let err = request(Some(2)).await.0.unwrap_err();
        assert!(format!("{err:#}").contains("beyond the current"), "{err:#}");
    }

    #[rocket::async_test]
    async fn legacy_temp_ca_rpc_returns_a_separate_ca_and_the_served_root() {
        assert!(dstack_kms_rpc::kms_server::KMSMethod::from_str("GetTempCaCert").is_some());
        let dir = tempfile::tempdir().unwrap();
        let (url, _) = serve_concurrent_auth_api(AUTH_API_INFO);
        let state = kms_state(dir.path(), &url);
        let response = RpcHandler {
            state: state.clone(),
            attestation: Default::default(),
            remote_endpoint: None,
        }
        .get_temp_ca_cert()
        .await
        .unwrap();
        let temp_ca = CaCert::new(response.temp_ca_cert, response.temp_ca_key).unwrap();
        assert_ne!(temp_ca.key.public_key_der(), state.rpc_ca_pubkey);
        assert_eq!(response.ca_cert, state.epoch_root(0).unwrap().ca.pem_cert);
    }

    #[rocket::async_test]
    async fn app_epoch_lookups_are_cached_per_app_for_one_second() {
        use std::sync::atomic::Ordering;
        let dir = tempfile::tempdir().unwrap();
        let (url, requests) = serve_concurrent_auth_api(r#"{"currentAppEpoch":2}"#);
        let state = kms_state(dir.path(), &url);
        for _ in 0..3 {
            assert_eq!(state.app_epoch(&[0x11; 20]).await.unwrap(), 2);
        }
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        // Another app is looked up separately.
        state.app_epoch(&[0x22; 20]).await.unwrap();
        assert_eq!(requests.load(Ordering::SeqCst), 2);
        tokio::time::sleep(AUTH_API_CACHE_TTL + Duration::from_millis(100)).await;
        state.app_epoch(&[0x11; 20]).await.unwrap();
        assert_eq!(requests.load(Ordering::SeqCst), 3);
    }

    #[rocket::async_test]
    async fn concurrent_get_meta_calls_share_one_auth_api_request() {
        let dir = tempfile::tempdir().unwrap();
        let (url, upstream_requests) = serve_concurrent_auth_api(AUTH_API_INFO);
        let state = kms_state(dir.path(), &url);

        let burst: Vec<_> = (0..24)
            .map(|_| {
                let state = state.clone();
                rocket::tokio::spawn(async move {
                    RpcHandler {
                        state,
                        attestation: Default::default(),
                        remote_endpoint: None,
                    }
                    .get_meta()
                    .await
                })
            })
            .collect();
        for handle in burst {
            let meta = handle.await.unwrap().unwrap();
            assert_eq!(meta.chain_id, Some(1));
            assert_eq!(meta.gateway_app_id.as_deref(), Some("0xgateway"));
        }
        assert_eq!(
            upstream_requests.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[rocket::async_test]
    async fn get_meta_keeps_the_last_good_auth_info_while_the_backend_fails() {
        let dir = tempfile::tempdir().unwrap();
        let (url, server) =
            upgrade_authority::tests::serve_with_status(vec![(200, AUTH_API_INFO), (503, "down")]);
        let state = kms_state(dir.path(), &url);
        let meta = RpcHandler {
            state: state.clone(),
            attestation: Default::default(),
            remote_endpoint: None,
        }
        .get_meta()
        .await
        .unwrap();
        assert_eq!(meta.chain_id, Some(1));
        state
            .age_auth_info(AUTH_INFO_REFRESH + Duration::from_secs(1))
            .await;
        assert!(state.fetch_auth_info().await.is_err());
        let meta = RpcHandler {
            state,
            attestation: Default::default(),
            remote_endpoint: None,
        }
        .get_meta()
        .await
        .unwrap();
        assert_eq!(meta.chain_id, Some(1));
        let _ = server.join();
    }

    #[rocket::async_test]
    async fn get_meta_refuses_auth_info_past_max_staleness() {
        let dir = tempfile::tempdir().unwrap();
        let (url, server) = upgrade_authority::tests::serve_with_status(vec![(200, AUTH_API_INFO)]);
        let state = kms_state(dir.path(), &url);
        RpcHandler {
            state: state.clone(),
            attestation: Default::default(),
            remote_endpoint: None,
        }
        .get_meta()
        .await
        .unwrap();
        let _ = server.join();
        state
            .age_auth_info(AUTH_INFO_MAX_STALE + Duration::from_secs(1))
            .await;
        let err = RpcHandler {
            state,
            attestation: Default::default(),
            remote_endpoint: None,
        }
        .get_meta()
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("too stale"), "{err:#}");
    }

    #[rocket::async_test]
    async fn concurrent_stale_get_meta_calls_share_one_live_fetch() {
        let dir = tempfile::tempdir().unwrap();
        let (url, upstream_requests) = serve_concurrent_auth_api(AUTH_API_INFO);
        let state = kms_state(dir.path(), &url);

        RpcHandler {
            state: state.clone(),
            attestation: Default::default(),
            remote_endpoint: None,
        }
        .get_meta()
        .await
        .unwrap();
        assert_eq!(
            upstream_requests.load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        state
            .age_auth_info(AUTH_INFO_MAX_STALE + Duration::from_secs(1))
            .await;

        let burst: Vec<_> = (0..24)
            .map(|_| {
                let state = state.clone();
                rocket::tokio::spawn(async move {
                    RpcHandler {
                        state,
                        attestation: Default::default(),
                        remote_endpoint: None,
                    }
                    .get_meta()
                    .await
                })
            })
            .collect();
        for handle in burst {
            let meta = handle.await.unwrap().unwrap();
            assert_eq!(meta.chain_id, Some(1));
        }
        assert_eq!(
            upstream_requests.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "N concurrent stale GetMeta must not each force a live fetch after the first succeeds"
        );
    }

    fn cache_lookups(result: &str, count: u64) -> String {
        format!(
            "dstack_kms_cache_lookups_total{{cache=\"env_encrypt_pubkey\",result=\"{result}\"}} {count}\n"
        )
    }

    #[rocket::async_test]
    async fn get_app_env_encrypt_pub_key_is_cached_per_app() {
        use std::sync::atomic::Ordering;
        let dir = tempfile::tempdir().unwrap();
        let (url, requests) = serve_concurrent_auth_api(r#"{"currentAppEpoch":0}"#);
        let state = kms_state(dir.path(), &url);
        let app_id = vec![0x11; 20];

        let first = RpcHandler {
            state: state.clone(),
            attestation: Default::default(),
            remote_endpoint: None,
        }
        .get_app_env_encrypt_pub_key(AppId {
            app_id: app_id.clone(),
        })
        .await
        .unwrap();
        for _ in 0..2 {
            let again = RpcHandler {
                state: state.clone(),
                attestation: Default::default(),
                remote_endpoint: None,
            }
            .get_app_env_encrypt_pub_key(AppId {
                app_id: app_id.clone(),
            })
            .await
            .unwrap();
            assert_eq!(again.public_key, first.public_key);
            assert_eq!(again.signature, first.signature);
            assert!(again.timestamp >= first.timestamp);
        }
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        let metrics = state.metrics().render_prometheus();
        assert!(metrics.contains(&cache_lookups("miss", 1)), "{metrics}");
        assert!(metrics.contains(&cache_lookups("hit", 2)), "{metrics}");

        tokio::time::sleep(AUTH_API_CACHE_TTL + Duration::from_millis(100)).await;
        RpcHandler {
            state: state.clone(),
            attestation: Default::default(),
            remote_endpoint: None,
        }
        .get_app_env_encrypt_pub_key(AppId {
            app_id: app_id.clone(),
        })
        .await
        .unwrap();
        assert_eq!(
            requests.load(Ordering::SeqCst),
            1,
            "a cached env encrypt pubkey must not re-read the app epoch after AUTH_API_CACHE_TTL"
        );

        let other = RpcHandler {
            state: state.clone(),
            attestation: Default::default(),
            remote_endpoint: None,
        }
        .get_app_env_encrypt_pub_key(AppId {
            app_id: vec![0x22; 20],
        })
        .await
        .unwrap();
        assert_ne!(other.public_key, first.public_key);
        assert_eq!(requests.load(Ordering::SeqCst), 2);
        let metrics = state.metrics().render_prometheus();
        assert!(metrics.contains(&cache_lookups("miss", 2)), "{metrics}");
        assert!(metrics.contains(&cache_lookups("hit", 3)), "{metrics}");
    }

    #[rocket::async_test]
    async fn invalid_client_quote_allows_get_meta_and_sign_cert_but_rejects_get_app_key() {
        use ra_tls::{
            attestation::{
                Attestation, AttestationQuote, AttestationVerifierConfig, DstackNitroQuote,
                QuoteContentType, RootCaPaths, TdxQuote,
            },
            cert::CertRequest,
            rcgen::PKCS_ECDSA_P256_SHA256,
        };

        let dir = tempfile::tempdir().unwrap();
        let attester = mock_attestation::nsm::NsmGenerator::new().unwrap();
        let attestation_root = dir.path().join("nitro-root.pem");
        fs::write(&attestation_root, attester.root_ca_pem()).unwrap();

        let initial = kms_state(dir.path(), "http://127.0.0.1:1");
        let mut config = initial.config.clone();
        config.nitro_enclave_key_release = true;
        config.attestation = AttestationVerifierConfig {
            insecure_allow_external_trust_anchors: true,
            root_ca: RootCaPaths {
                aws_nitro_enclave: Some(attestation_root),
                ..Default::default()
            },
            ..Default::default()
        };
        let keyring = Keyring::load(&config).unwrap();
        let auth_ok = epoch_answer(&keyring, true, 0, 0);
        let (url, _server) = upgrade_authority::tests::serve(vec![
            AUTH_API_INFO.to_string(),
            auth_ok.clone(),
            auth_ok,
        ]);
        config.auth_api = upgrade_authority::tests::webhook(url);
        let rpc_ca = keyring.roots[0].ca.pem_cert.clone();
        let state = KmsState::new(config, keyring, rpc_ca).unwrap();

        // Client cert carrying an invalid quote (report_data mismatch).
        let cert_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let bad_att = Attestation {
            quote: AttestationQuote::DstackTdx(TdxQuote {
                quote: vec![1, 2, 3],
                event_log: vec![],
            }),
            runtime_events: vec![],
            report_data: [0; 64],
            config: String::new(),
            report: (),
        }
        .into_versioned();
        let bad_cert = CertRequest::builder()
            .subject("bad-quote-client")
            .key(&cert_key)
            .attestation(&bad_att)
            .build()
            .self_signed()
            .unwrap();
        let bad_client_att = ClientAttestation::new(
            bad_cert.der().to_vec(),
            cert_key.public_key_der(),
            state.attestation_verifier(),
        );

        let meta = RpcHandler {
            state: state.clone(),
            attestation: bad_client_att.clone(),
            remote_endpoint: None,
        }
        .get_meta()
        .await
        .unwrap();
        assert_eq!(meta.chain_id, Some(1));

        // SignCert with a valid Nitro CSR succeeds even though the client cert's quote is invalid.
        let csr_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let csr_pubkey = csr_key.public_key_der();
        let report_data = QuoteContentType::RaTlsCert.to_report_data(&csr_pubkey);
        let pcrs: std::collections::BTreeMap<u16, Vec<u8>> = [0, 1, 2, 4]
            .into_iter()
            .map(|i| (i, vec![i as u8 + 1; 48]))
            .collect();
        let os_image_hash = sha256_chunks(&[&pcrs[&0], &pcrs[&1], &pcrs[&2]]);
        let csr_att = Attestation {
            quote: AttestationQuote::DstackNitroEnclave(DstackNitroQuote {
                nsm_quote: attester.attest_with_pcrs(&report_data, pcrs).unwrap(),
            }),
            runtime_events: vec![runtime_event("app-id", vec![0x22; 20])],
            report_data,
            config: String::new(),
            report: (),
        }
        .into_versioned();
        let vm_config =
            serde_json::json!({ "os_image_hash": hex::encode(os_image_hash) }).to_string();
        let (_, sign_req) = cert_request(&csr_key, csr_att.clone(), vm_config);
        let signed = RpcHandler {
            state: state.clone(),
            attestation: bad_client_att.clone(),
            remote_endpoint: None,
        }
        .sign_cert(sign_req)
        .await
        .unwrap();
        assert!(!signed.certificate_chain.is_empty());

        // Also verify ClientAttestation::resolve caches a valid Nitro client cert.
        let good_cert = CertRequest::builder()
            .subject("good-quote-client")
            .key(&csr_key)
            .attestation(&csr_att)
            .build()
            .self_signed()
            .unwrap();
        let good_client_att = ClientAttestation::new(
            good_cert.der().to_vec(),
            csr_pubkey,
            state.attestation_verifier(),
        );
        let first = good_client_att.resolve().await.unwrap().unwrap() as *const _;
        let second = good_client_att.resolve().await.unwrap().unwrap() as *const _;
        assert_eq!(first, second);

        // GetAppKey resolves the client cert's attestation and rejects the bad quote.
        let err = RpcHandler {
            state,
            attestation: bad_client_att,
            remote_endpoint: None,
        }
        .get_app_key(GetAppKeyRequest {
            api_version: 1,
            vm_config: String::new(),
            root_epoch: None,
            app_epoch: None,
            launch_ticket: String::new(),
            app_key_seed: false,
        })
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("invalid quote"), "{err:#}");
    }
}
