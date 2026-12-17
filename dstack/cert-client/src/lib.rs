// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use dstack_kms_rpc::{kms_client::KmsClient, AppKeyResponse, GetAppKeyRequest, SignCertRequest};
use dstack_types::{AppKeys, KeyProvider, SysConfig};
use ra_rpc::client::{CertInfo, PinnedIssuer, RaClient, RaClientConfig};
use ra_tls::{
    attestation::{AppInfo, AttestationVerifier, VersionedAttestation},
    cert::{generate_self_signed_ra_cert, CaCert, CertPair, CertSigningRequestV2},
};

pub enum CertRequestClient {
    Local {
        ca: Box<CaCert>,
    },
    Kms {
        client: KmsClient<RaClient>,
        vm_config: String,
        launch_ticket: String,
    },
}

/// The identity a locally issued certificate should carry, if any.
///
/// Reading the attestation unverified is sound only here: the guest agent signs
/// its own CSR with a CA key it already holds.
fn local_ca_app_info(attestation: &VersionedAttestation) -> Option<AppInfo> {
    attestation.clone().into_v1().decode_app_info(false).ok()
}

const KMS_RPC_CERT_USAGE: &str = "kms:rpc";

const DETERMINISTIC_BACKOFF_INITIAL: Duration = Duration::from_secs(30);
pub const QUOTE_BACKOFF_CAP: Duration = Duration::from_secs(60 * 60);
/// Short enough that a later policy allow is not hidden for an hour.
pub const DENIAL_BACKOFF_CAP: Duration = Duration::from_secs(3 * 60);

/// A KMS failure that will not succeed without a guest or policy change.
///
/// Matched on the HTTP status the KMS attaches, not on error text. Transient
/// failures (PCCS, chain RPC) are 503 and are not deterministic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KmsFailureKind {
    Denied,
    InvalidQuote,
}

impl KmsFailureKind {
    pub const fn cap(self) -> Duration {
        match self {
            Self::Denied => DENIAL_BACKOFF_CAP,
            Self::InvalidQuote => QUOTE_BACKOFF_CAP,
        }
    }
}

#[derive(Debug)]
struct KmsSignCertError {
    kind: KmsFailureKind,
    source: anyhow::Error,
}

impl std::fmt::Display for KmsSignCertError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.source, f)
    }
}

impl std::error::Error for KmsSignCertError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.source()
    }
}

/// Tag an error returned by the KMS `SignCert` RPC with [`KmsFailureKind`]
/// when its HTTP status is deterministic.
pub fn tag_kms_sign_cert_error(err: anyhow::Error) -> anyhow::Error {
    let Some(status) = err.chain().find_map(|cause| {
        cause
            .downcast_ref::<ra_rpc::RpcStatusError>()
            .map(|e| e.status)
    }) else {
        return err;
    };
    let kind = match status {
        ra_rpc::CODE_FORBIDDEN => KmsFailureKind::Denied,
        ra_rpc::CODE_UNPROCESSABLE => KmsFailureKind::InvalidQuote,
        _ => return err,
    };
    anyhow::Error::new(KmsSignCertError { kind, source: err })
}

/// Classify a KMS SignCert error from its tagged RPC status. Non-SignCert RPC
/// errors (such as gateway `Info` / `RegisterCvm`) and transport failures are
/// left untagged and treated as retryable.
pub fn kms_failure_kind(err: &anyhow::Error) -> Option<KmsFailureKind> {
    err.chain()
        .find_map(|cause| cause.downcast_ref::<KmsSignCertError>().map(|e| e.kind))
}

#[derive(Debug, Default)]
struct BackoffSlot {
    next_attempt: Option<Instant>,
    delay: Duration,
    last_error: Option<String>,
}

impl BackoffSlot {
    fn check(&self) -> Result<()> {
        if let Some(until) = self.next_attempt {
            let now = Instant::now();
            if now < until {
                let remaining = until.saturating_duration_since(now);
                let reason = self
                    .last_error
                    .as_deref()
                    .unwrap_or("a deterministic kms error");
                bail!(
                    "cached cooldown after a deterministic kms error ({}s remaining): {reason}",
                    remaining.as_secs().max(1)
                );
            }
        }
        Ok(())
    }

    fn record(&mut self, err: &anyhow::Error, cap: Duration) {
        let now = Instant::now();
        self.last_error = Some(truncate_error(err));
        if self.next_attempt.is_some_and(|until| now < until) {
            return;
        }
        let delay = if self.delay.is_zero() {
            DETERMINISTIC_BACKOFF_INITIAL.min(cap)
        } else {
            self.delay.min(cap)
        };
        self.next_attempt = Some(now + delay);
        self.delay = delay.saturating_mul(2).min(cap);
    }
}

/// Exponential backoff for repeating deterministic KMS failures.
/// Quote verdicts (422) and policy denials (403) keep separate slots so
/// one kind cannot collide with or dodge the other's throttle. Network
/// errors leave both slots unchanged.
#[derive(Debug, Default)]
pub struct ErrorBackoff {
    quote: BackoffSlot,
    deny: BackoffSlot,
}

impl ErrorBackoff {
    /// Fail immediately while a deterministic error is still cooling down.
    pub fn check(&self) -> Result<()> {
        self.quote.check()?;
        self.deny.check()
    }

    pub fn record_success(&mut self) {
        *self = Self::default();
    }

    pub fn record_failure(&mut self, err: &anyhow::Error) {
        let Some(kind) = kms_failure_kind(err) else {
            return;
        };
        match kind {
            KmsFailureKind::InvalidQuote => self.quote.record(err, kind.cap()),
            KmsFailureKind::Denied => self.deny.record(err, kind.cap()),
        }
    }
}

fn truncate_error(err: &anyhow::Error) -> String {
    let msg = format!("{err:#}");
    let end = msg.floor_char_boundary(128);
    msg[..end].to_string()
}

/// The KMS root also anchors every per-app CA, whose leaves may carry any
/// hostname an app asks for, so pinning the root alone accepts any app's
/// certificate. Only the KMS's own RPC certificate carries `kms:rpc`.
pub fn validate_kms_rpc_cert(cert: Option<CertInfo>) -> Result<()> {
    let Some(cert) = cert else {
        bail!("missing server cert");
    };
    let Some(usage) = cert.special_usage else {
        bail!("missing server cert usage");
    };
    if usage != KMS_RPC_CERT_USAGE {
        bail!("invalid server cert usage: {usage}");
    }
    Ok(())
}

/// Fetch keys directly over the attested connection, without a metadata/CA preflight.
/// A supplied CA always pins the connection, independently of the epoch selector.
/// Callers retain the startup KMS CA for the CVM lifetime, including later key
/// requests. Without a supplied CA, bind the response CA to this connection and
/// establish its identity through the provider pin or launch-measurement policy.
/// A supplied CA, else a non-empty `key_provider_id`, pins the TLS handshake so
/// the request is never sent to a server without a `kms:rpc` certificate.
pub async fn request_app_keys(
    url: String,
    request: GetAppKeyRequest,
    client_cert: CertPair,
    attestation_verifier: Arc<AttestationVerifier>,
    trusted_ca: Option<String>,
    key_provider_id: &[u8],
) -> Result<AppKeyResponse> {
    let pinned_issuer = match trusted_ca.as_deref() {
        Some(ca) => Some(kms_rpc_pin(ca_pubkey(ca)?)),
        None if !key_provider_id.is_empty() => Some(kms_rpc_pin(key_provider_id.to_vec())),
        None => None,
    };
    let server_cert = Arc::new(Mutex::new(None));
    let captured = server_cert.clone();
    let client = RaClientConfig::builder()
        .remote_uri(url)
        .tls_client_cert(client_cert.cert_pem)
        .tls_client_key(client_cert.key_pem)
        .tls_skip_ca_verification(trusted_ca.is_none())
        .maybe_tls_pinned_issuer(pinned_issuer)
        .tls_built_in_root_certs(false)
        .maybe_tls_ca_cert(trusted_ca.clone())
        .attestation_verifier(attestation_verifier)
        .cert_validator(Box::new(move |info| {
            let info = info.context("missing KMS server certificate")?;
            if info.attestation.is_none() {
                bail!("KMS server certificate has no verified attestation");
            }
            let cert_der = info.cert_der.clone();
            validate_kms_rpc_cert(Some(info))?;
            *captured
                .lock()
                .map_err(|_| anyhow::anyhow!("KMS certificate lock poisoned"))? = Some(cert_der);
            Ok(())
        }))
        .build()
        .into_client()?;
    let requested_root_epoch = request.root_epoch;
    let requested_app_epoch = request.app_epoch;
    let response = KmsClient::new(client).get_app_key(request).await?;
    if requested_root_epoch.is_some_and(|epoch| epoch != response.root_epoch) {
        bail!("KMS returned a different root epoch than requested");
    }
    if requested_app_epoch.is_some_and(|epoch| epoch != response.app_epoch) {
        bail!("KMS returned a different app epoch than requested");
    }
    let cert = server_cert
        .lock()
        .map_err(|_| anyhow::anyhow!("KMS certificate lock poisoned"))?;
    validate_kms_root(
        cert.as_deref().context("missing KMS server certificate")?,
        trusted_ca.as_deref().unwrap_or(&response.ca_cert),
    )?;
    Ok(response)
}

fn validate_kms_root(server_cert: &[u8], root_ca: &str) -> Result<()> {
    let (_, pem) =
        x509_parser::pem::parse_x509_pem(root_ca.as_bytes()).context("invalid KMS root CA")?;
    let root = pem.parse_x509().context("invalid KMS root CA")?;
    let (_, leaf) =
        x509_parser::parse_x509_certificate(server_cert).context("invalid KMS RPC certificate")?;
    if !root.is_ca() || !root.validity().is_valid() || !leaf.validity().is_valid() {
        bail!("invalid or expired KMS certificate");
    }
    if leaf.issuer() != root.subject() {
        bail!("KMS RPC certificate issuer does not match the root CA");
    }
    leaf.verify_signature(Some(root.public_key()))
        .context("KMS root CA did not sign the attested RPC certificate")
}

fn kms_rpc_pin(pubkey: Vec<u8>) -> PinnedIssuer {
    PinnedIssuer {
        pubkey,
        usage: KMS_RPC_CERT_USAGE.into(),
    }
}

fn ca_pubkey(ca: &str) -> Result<Vec<u8>> {
    let (_, pem) =
        x509_parser::pem::parse_x509_pem(ca.as_bytes()).context("invalid KMS root CA")?;
    let root = pem.parse_x509().context("invalid KMS root CA")?;
    Ok(root.public_key().raw.to_vec())
}

fn kms_client(
    url: String,
    ca_cert: String,
    client_cert_pem: String,
    client_key_pem: String,
    attestation_verifier: Arc<AttestationVerifier>,
) -> Result<KmsClient<RaClient>> {
    let pinned_issuer = kms_rpc_pin(ca_pubkey(&ca_cert)?);
    let ra_client = RaClientConfig::builder()
        .remote_uri(url)
        .tls_client_cert(client_cert_pem)
        .tls_client_key(client_key_pem)
        .tls_ca_cert(ca_cert)
        .tls_pinned_issuer(pinned_issuer)
        .tls_built_in_root_certs(false)
        .attestation_verifier(attestation_verifier)
        // Root pin plus `kms:rpc` already identify the KMS; re-verifying its
        // quote on every `SignCert` would only add a collateral fetch.
        .verify_server_attestation(false)
        .cert_validator(Box::new(validate_kms_rpc_cert))
        .build()
        .into_client()
        .context("Failed to create RA client")?;
    Ok(KmsClient::new(ra_client))
}

impl CertRequestClient {
    pub async fn sign_csr(
        &self,
        csr: &CertSigningRequestV2,
        signature: &[u8],
    ) -> Result<Vec<String>> {
        match self {
            CertRequestClient::Local { ca } => {
                let app_info = local_ca_app_info(&csr.attestation);
                let cert = ca
                    .sign_csr(csr, app_info.as_ref(), None, "app:custom")
                    .context("Failed to sign certificate")?;
                Ok(vec![cert.pem(), ca.pem_cert.clone()])
            }
            CertRequestClient::Kms {
                client,
                vm_config,
                launch_ticket,
            } => {
                let response = client
                    .sign_cert(SignCertRequest {
                        api_version: 2,
                        csr: csr.to_vec(),
                        signature: signature.to_vec(),
                        vm_config: vm_config.clone(),
                        launch_ticket: launch_ticket.clone(),
                    })
                    .await
                    .map_err(tag_kms_sign_cert_error)?;
                Ok(response.certificate_chain)
            }
        }
    }

    /// Fetch app keys from the startup KMS, using its current epochs for omitted selectors.
    pub async fn get_app_key(
        &self,
        root_epoch: Option<u32>,
        app_epoch: Option<u32>,
    ) -> Result<AppKeyResponse> {
        let CertRequestClient::Kms {
            client,
            vm_config,
            launch_ticket,
        } = self
        else {
            bail!("only KMS-provided keys have older root epochs");
        };
        let response = client
            .get_app_key(GetAppKeyRequest {
                api_version: 1,
                vm_config: vm_config.clone(),
                root_epoch,
                app_epoch,
                launch_ticket: launch_ticket.clone(),
            })
            .await?;
        if root_epoch.is_some_and(|epoch| epoch != response.root_epoch) {
            bail!("KMS returned a different root epoch than requested");
        }
        if app_epoch.is_some_and(|epoch| epoch != response.app_epoch) {
            bail!("KMS returned a different app epoch than requested");
        }
        Ok(response)
    }

    pub async fn get_root_ca(&self) -> Result<String> {
        match self {
            CertRequestClient::Local { ca } => Ok(ca.pem_cert.clone()),
            CertRequestClient::Kms { client, .. } => Ok(client.get_meta().await?.ca_cert),
        }
    }

    pub async fn create(
        keys: &AppKeys,
        attestation_verifier: Arc<AttestationVerifier>,
        sys_config: &SysConfig,
    ) -> Result<CertRequestClient> {
        match &keys.key_provider {
            KeyProvider::None { key }
            | KeyProvider::Local { key, .. }
            | KeyProvider::SevSnp { key }
            | KeyProvider::TdxSeal { key }
            | KeyProvider::Tpm { key, .. } => {
                let ca = CaCert::new(keys.ca_cert.clone(), key.clone())
                    .context("Failed to create CA")?;
                Ok(CertRequestClient::Local { ca: Box::new(ca) })
            }
            KeyProvider::Kms { url, .. } => {
                // Self-issued: the KMS authenticates the quote inside this certificate,
                // not whoever signed it.
                let client_cert =
                    generate_self_signed_ra_cert(None).context("Failed to generate RA cert")?;
                let client = kms_client(
                    url.clone(),
                    keys.ca_cert.clone(),
                    client_cert.cert_pem,
                    client_cert.key_pem,
                    attestation_verifier,
                )?;
                Ok(CertRequestClient::Kms {
                    client,
                    vm_config: sys_config.vm_config.clone(),
                    launch_ticket: sys_config.launch_ticket.clone().unwrap_or_default(),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ra_tls::{
        attestation::{Attestation, AttestationQuote, StackEvidence, TdxQuote},
        cert::{CertConfigV2, CertRequest, CertSigningRequestV2},
        kdf,
        rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256},
        traits::CertExt,
    };

    /// The guest agent simulator's attestation, the same bytes every gateway
    /// suite runs against. Used rather than a hand-built one because the value
    /// under test is what `decode_app_info` reads out of a real event log --
    /// a synthetic attestation would prove the plumbing and not the decode.
    const SIMULATOR_ATTESTATION: &[u8] = include_bytes!("../../../sdk/simulator/attestation.bin");

    /// The app id `SIMULATOR_ATTESTATION` decodes to. Written out rather than
    /// recomputed, so a change in either the fixture or the decode shows up
    /// here as a failure instead of being silently agreed with.
    const SIMULATOR_APP_ID: &str = "5bb4ff9a3837357f19dc176407a5709c62eb6c56";

    fn simulator_attestation() -> VersionedAttestation {
        VersionedAttestation::from_bytes(SIMULATOR_ATTESTATION).expect("decode fixture")
    }

    /// The simulator's attestation with the app-id event's payload emptied.
    ///
    /// This is the case the empty app id filter in `sign_csr` exists for and the
    /// only one that reaches it: `find_event_payload` returns an empty vec for a
    /// missing or empty payload, so `decode_app_info` SUCCEEDS and hands back an
    /// AppInfo whose app_id is empty. The undecodable attestation below does not
    /// reach the filter at all -- it fails earlier, at `.ok()` -- so it cannot
    /// stand in for this. Only the digest is measured, so clearing the payload
    /// leaves the RTMR replay intact.
    fn attestation_with_empty_app_id() -> VersionedAttestation {
        let mut attestation = simulator_attestation().into_v1();
        let StackEvidence::Dstack {
            ref mut runtime_events,
            ..
        } = attestation.stack
        else {
            panic!("the simulator fixture is expected to carry dstack stack evidence");
        };
        let mut found = false;
        for event in runtime_events.iter_mut() {
            if event.event == "app-id" {
                event.payload = Vec::new();
                found = true;
            }
        }
        assert!(
            found,
            "fixture must carry an app-id event for this to mean anything"
        );
        VersionedAttestation::V1 { attestation }
    }

    /// An attestation carrying nothing decodable: the case where no app id can
    /// be read at all.
    fn undecodable_attestation() -> VersionedAttestation {
        Attestation {
            quote: AttestationQuote::DstackTdx(TdxQuote {
                quote: vec![],
                event_log: vec![],
            }),
            runtime_events: vec![],
            report_data: [0u8; 64],
            config: "".into(),
            report: (),
        }
        .into_versioned()
    }

    fn csr_with(attestation: VersionedAttestation, pubkey: Vec<u8>) -> CertSigningRequestV2 {
        CertSigningRequestV2 {
            confirm: "please sign cert:".to_string(),
            pubkey,
            config: CertConfigV2 {
                org_name: None,
                subject: "local-ca-test".to_string(),
                subject_alt_names: vec![],
                usage_server_auth: true,
                usage_client_auth: true,
                ext_quote: false,
                // Deliberately off. `sign_csr` derives app *info* separately
                // when this is set, and hard fails when it cannot -- which
                // would mask the app *id* path this is about. The gateway does
                // set it, which is why the break showed on the client side
                // only.
                ext_app_info: false,
                not_before: None,
                not_after: None,
            },
            attestation,
        }
    }

    fn local_client() -> CertRequestClient {
        let key = KeyPair::generate().expect("ca key");
        let mut params = CertificateParams::new(vec![]).expect("ca params");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).expect("ca cert");
        let ca = CaCert::new(cert.pem(), key.serialize_pem()).expect("ca");
        CertRequestClient::Local { ca: Box::new(ca) }
    }

    /// Sign through the real `CertRequestClient::Local` branch and read the
    /// app-id extension back off the leaf, the way a peer does.
    async fn issued_app_id(attestation: VersionedAttestation) -> Option<Vec<u8>> {
        let leaf_key = KeyPair::generate().expect("leaf key");
        let csr = csr_with(attestation, leaf_key.public_key_der());
        let chain = local_client()
            .sign_csr(&csr, &[])
            .await
            .expect("local signing");
        let (_, leaf) = x509_parser::pem::parse_x509_pem(chain[0].as_bytes()).expect("leaf pem");
        let (_, leaf) = x509_parser::parse_x509_certificate(&leaf.contents).expect("leaf der");
        leaf.get_app_id().expect("read app id")
    }

    /// The contract dstack-gateway's cluster mTLS rests on.
    ///
    /// `AppIdValidator` (the sync client) and `ensure_from_gateway` (the RPC
    /// handler) read this extension with no fallback, so a locally issued
    /// certificate without it is rejected by every peer. Reverting the stamp to
    /// the `None` it used to pass turns this red.
    #[tokio::test]
    async fn a_locally_issued_certificate_carries_the_attested_app_id() {
        let app_id = issued_app_id(simulator_attestation()).await;
        assert_eq!(
            app_id.as_deref().map(hex::encode).as_deref(),
            Some(SIMULATOR_APP_ID),
            "a peer that pins app_id must be able to read it off a local CA's certificate"
        );
    }

    /// And what must NOT happen: an attestation yielding nothing leaves the
    /// extension absent rather than stamping an empty value.
    ///
    /// An empty app id in the extension is not "unknown", it is a value, and
    /// both consumers compare by equality -- so every app without an app-id
    /// event would have matched every other one. Dropping the empty app id filter
    /// in `CaCert::sign_csr` turns this red.
    #[tokio::test]
    async fn an_attestation_with_no_app_id_leaves_the_extension_absent() {
        assert_eq!(
            issued_app_id(attestation_with_empty_app_id()).await,
            None,
            "an empty app id must be absent, not stamped"
        );
        assert_eq!(issued_app_id(undecodable_attestation()).await, None);
    }

    fn app_info_for(app_id: &[u8]) -> AppInfo {
        AppInfo {
            app_id: app_id.to_vec(),
            instance_id: Vec::new(),
            device_id: Vec::new(),
            mr_system: [0u8; 32],
            mr_aggregated: [0u8; 32],
            key_provider_info: Vec::new(),
            os_image_hash: Vec::new(),
            compose_hash: Vec::new(),
            init_script_hashes: None,
        }
    }

    fn p256_key() -> KeyPair {
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key")
    }

    /// The KMS root CA, as `onboard_service::Keys::from_keys` builds it.
    fn kms_root() -> CaCert {
        let key = p256_key();
        let cert = CertRequest::builder()
            .org_name("Dstack")
            .subject("Dstack KMS CA")
            .ca_level(1)
            .key(&key)
            .build()
            .self_signed()
            .expect("root cert");
        CaCert::from_parts(key, cert)
    }

    /// The KMS's own RPC certificate chain and key.
    fn kms_rpc_cert(root: &CaCert, domain: &str) -> (String, String) {
        let key = p256_key();
        let cert = root
            .sign(
                CertRequest::builder()
                    .subject(domain)
                    .alt_names(&[domain.to_string()])
                    .special_usage("kms:rpc")
                    .usage_server_auth(true)
                    .key(&key)
                    .build(),
            )
            .expect("rpc cert");
        (
            format!("{}\n{}", cert.pem(), root.pem_cert),
            key.serialize_pem(),
        )
    }

    /// What `SignCert` returns to an app asking for `domain`: a leaf under the
    /// per-app CA `derive_app_ca` builds.
    fn app_cert(root: &CaCert, app_id: &[u8], domain: &str) -> (String, String) {
        let app_key = kdf::derive_p256_key_pair(&root.key, &[app_id, b"app-ca"]).expect("key");
        let app_ca = root
            .sign(
                CertRequest::builder()
                    .key(&app_key)
                    .org_name("Dstack")
                    .subject("Dstack App CA")
                    .ca_level(0)
                    .app_id(app_id)
                    .special_usage("app:ca")
                    .build(),
            )
            .expect("app ca");
        let app_ca = CaCert::from_parts(app_key, app_ca);
        let key = p256_key();
        let mut csr = csr_with(undecodable_attestation(), key.public_key_der());
        csr.config.subject_alt_names = vec![domain.to_string()];
        let leaf = app_ca
            .sign_csr(&csr, Some(&app_info_for(app_id)), None, "app:custom")
            .expect("sign csr");
        (
            format!("{}\n{}\n{}", leaf.pem(), app_ca.pem_cert, root.pem_cert),
            key.serialize_pem(),
        )
    }

    #[test]
    fn generated_epoch_selectors_preserve_omission_and_explicit_zero() {
        use prpc::Message;

        let default = GetAppKeyRequest::default();
        assert_eq!((default.root_epoch, default.app_epoch), (None, None));
        for json in ["{}", r#"{"api_version":1,"vm_config":""}"#] {
            let request: GetAppKeyRequest = serde_json::from_str(json).unwrap();
            assert_eq!((request.root_epoch, request.app_epoch), (None, None));
        }
        for root_epoch in [None, Some(0), Some(7)] {
            for app_epoch in [None, Some(0), Some(9)] {
                let request = GetAppKeyRequest {
                    root_epoch,
                    app_epoch,
                    ..Default::default()
                };
                let json = serde_json::to_vec(&request).unwrap();
                let from_json: GetAppKeyRequest = serde_json::from_slice(&json).unwrap();
                let from_proto =
                    GetAppKeyRequest::decode(request.encode_to_vec().as_slice()).unwrap();
                for decoded in [from_json, from_proto] {
                    assert_eq!(
                        (decoded.root_epoch, decoded.app_epoch),
                        (root_epoch, app_epoch)
                    );
                }
            }
        }
        let explicit: GetAppKeyRequest =
            serde_json::from_str(r#"{"root_epoch":0,"app_epoch":0}"#).unwrap();
        assert_eq!(
            (explicit.root_epoch, explicit.app_epoch),
            (Some(0), Some(0))
        );
    }

    #[rocket::post("/GetAppKey", data = "<request>")]
    fn direct_app_keys(
        request: String,
        _cert: rocket::mtls::Certificate<'_>,
        state: &rocket::State<(Arc<Mutex<String>>, Arc<Mutex<Vec<GetAppKeyRequest>>>)>,
    ) -> rocket::response::content::RawJson<String> {
        state
            .1
            .lock()
            .unwrap()
            .push(serde_json::from_str(&request).unwrap());
        rocket::response::content::RawJson(state.0.lock().unwrap().clone())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn direct_key_fetch_verifies_the_response_connection_without_preflight() {
        use ra_tls::attestation::{
            AttestationVerifierConfig, DstackNitroQuote, QuoteContentType, RootCaPaths,
        };
        use rocket::tls::Resolver as _;
        let dir = tempfile::tempdir().unwrap();
        let attester = mock_attestation::nsm::NsmGenerator::new().unwrap();
        let attestation_root = dir.path().join("attestation-root.pem");
        std::fs::write(&attestation_root, attester.root_ca_pem()).unwrap();
        let verifier = Arc::new(
            AttestationVerifier::load(&AttestationVerifierConfig {
                insecure_allow_external_trust_anchors: true,
                root_ca: RootCaPaths {
                    aws_nitro_enclave: Some(attestation_root),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap(),
        );
        let root = kms_root();
        let rpc_key = p256_key();
        let report_data = QuoteContentType::RaTlsCert.to_report_data(&rpc_key.public_key_der());
        let pcrs = [0, 1, 2, 4]
            .into_iter()
            .map(|i| (i, vec![i as u8; 48]))
            .collect();
        let evidence = attester.attest_with_pcrs(&report_data, pcrs).unwrap();
        let attestation = Attestation {
            quote: AttestationQuote::DstackNitroEnclave(DstackNitroQuote {
                nsm_quote: evidence,
            }),
            runtime_events: Vec::new(),
            report_data,
            config: String::new(),
            report: (),
        }
        .into_versioned();
        let rpc_cert = root
            .sign(
                CertRequest::builder()
                    .subject("localhost")
                    .alt_names(&["127.0.0.1".into()])
                    .key(&rpc_key)
                    .special_usage("kms:rpc")
                    .usage_server_auth(true)
                    .attestation(&attestation)
                    .build(),
            )
            .unwrap();
        let cert_path = dir.path().join("rpc.crt");
        let key_path = dir.path().join("rpc.key");
        std::fs::write(&cert_path, rpc_cert.pem()).unwrap();
        std::fs::write(&key_path, rpc_key.serialize_pem()).unwrap();
        let response = AppKeyResponse {
            ca_cert: root.pem_cert.clone(),
            root_epoch: 1,
            ..Default::default()
        };
        let figment = rocket::Config::figment()
            .merge(("port", 0))
            .merge(("address", "127.0.0.1"))
            .merge(("log_level", "off"))
            .merge(("shutdown.ctrlc", false))
            .merge(("tls.certs", cert_path))
            .merge(("tls.key", key_path));
        let (tx, rx) = tokio::sync::oneshot::channel();
        let tx = Mutex::new(Some(tx));
        let response_body = Arc::new(Mutex::new(serde_json::to_string(&response).unwrap()));
        let requests = Arc::new(Mutex::new(Vec::<GetAppKeyRequest>::new()));
        let server = rocket::custom(figment)
            .attach(ra_rpc::ratls_client_verifier::RaTlsClientAuth::fairing())
            .manage((response_body.clone(), requests.clone()))
            .mount("/", rocket::routes![direct_app_keys])
            .attach(rocket::fairing::AdHoc::on_liftoff("port", move |rocket| {
                if let Some(tx) = tx.lock().unwrap().take() {
                    let _ = tx.send(rocket.endpoints().find_map(|e| e.port()).unwrap());
                }
                Box::pin(async {})
            }))
            .ignite()
            .await
            .unwrap();
        let shutdown = server.shutdown();
        let task = tokio::spawn(server.launch());
        let url = format!("https://127.0.0.1:{}", rx.await.unwrap());
        let client_cert = || {
            let key = p256_key();
            let report_data = QuoteContentType::RaTlsCert.to_report_data(&key.public_key_der());
            let pcrs = [0, 1, 2, 4]
                .into_iter()
                .map(|i| (i, vec![i as u8; 48]))
                .collect();
            let evidence = attester.attest_with_pcrs(&report_data, pcrs).unwrap();
            let attestation = Attestation {
                quote: AttestationQuote::DstackNitroEnclave(DstackNitroQuote {
                    nsm_quote: evidence,
                }),
                runtime_events: Vec::new(),
                report_data,
                config: String::new(),
                report: (),
            }
            .into_versioned();
            let cert = CertRequest::builder()
                .subject("guest")
                .key(&key)
                .attestation(&attestation)
                .usage_client_auth(true)
                .build()
                .self_signed()
                .unwrap();
            CertPair {
                cert_pem: cert.pem(),
                key_pem: key.serialize_pem(),
            }
        };
        let request = || GetAppKeyRequest {
            api_version: 1,
            ..Default::default()
        };
        let result = request_app_keys(
            url.clone(),
            request(),
            client_cert(),
            verifier.clone(),
            None,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(result.ca_cert, response.ca_cert);
        assert_eq!(result.root_epoch, 1);
        let received = requests.lock().unwrap().last().unwrap().clone();
        assert_eq!((received.root_epoch, received.app_epoch), (None, None));

        // A provider pin is enforced in TLS, before the RPC handler runs.
        for (pin, ok) in [
            (root.key.public_key_der(), true),
            (kms_root().key.public_key_der(), false),
        ] {
            let before = requests.lock().unwrap().len();
            let result = request_app_keys(
                url.clone(),
                request(),
                client_cert(),
                verifier.clone(),
                None,
                &pin,
            )
            .await;
            assert_eq!(result.is_ok(), ok);
            assert_eq!(requests.lock().unwrap().len(), before + ok as usize);
        }

        let other_ca = kms_root().pem_cert;
        for requested_root_epoch in [None, Some(0), Some(1)] {
            let request = || GetAppKeyRequest {
                api_version: 1,
                root_epoch: requested_root_epoch,
                ..Default::default()
            };
            let selected = AppKeyResponse {
                root_epoch: requested_root_epoch.unwrap_or(1),
                ..response.clone()
            };
            *response_body.lock().unwrap() = serde_json::to_string(&selected).unwrap();
            // Omission and explicit epoch selectors have the same trust semantics.
            assert!(request_app_keys(
                url.clone(),
                request(),
                client_cert(),
                verifier.clone(),
                None,
                &[],
            )
            .await
            .is_ok());
            // An unrelated pin must fail in TLS, before the RPC handler runs.
            assert!(request_app_keys(
                url.clone(),
                request(),
                client_cert(),
                verifier.clone(),
                Some(other_ca.clone()),
                &[],
            )
            .await
            .is_err());

            let different_epoch_ca = AppKeyResponse {
                ca_cert: other_ca.clone(),
                ..selected
            };
            *response_body.lock().unwrap() = serde_json::to_string(&different_epoch_ca).unwrap();
            // A key response cannot replace the startup CA pin, even for default requests.
            let result = request_app_keys(
                url.clone(),
                request(),
                client_cert(),
                verifier.clone(),
                Some(root.pem_cert.clone()),
                &[],
            )
            .await
            .unwrap();
            assert_eq!(result.ca_cert, other_ca);
            // First-contact validation still requires the response CA to sign the RPC cert.
            assert!(request_app_keys(
                url.clone(),
                request(),
                client_cert(),
                verifier.clone(),
                None,
                &[],
            )
            .await
            .is_err());
        }
        assert_eq!(requests.lock().unwrap().len(), 11);

        let cert = client_cert();
        let client = CertRequestClient::Kms {
            client: kms_client(
                url.clone(),
                root.pem_cert.clone(),
                cert.cert_pem,
                cert.key_pem,
                verifier.clone(),
            )
            .unwrap(),
            vm_config: "selector-test".into(),
            launch_ticket: String::new(),
        };
        for root_epoch in [None, Some(0), Some(1)] {
            for app_epoch in [None, Some(0), Some(2)] {
                let selected = AppKeyResponse {
                    root_epoch: root_epoch.unwrap_or(3),
                    app_epoch: app_epoch.unwrap_or(4),
                    ..response.clone()
                };
                *response_body.lock().unwrap() = serde_json::to_string(&selected).unwrap();
                let result = client.get_app_key(root_epoch, app_epoch).await.unwrap();
                assert_eq!(
                    (result.root_epoch, result.app_epoch),
                    (selected.root_epoch, selected.app_epoch)
                );
                let received = requests.lock().unwrap().last().unwrap().clone();
                assert_eq!(
                    (received.root_epoch, received.app_epoch),
                    (root_epoch, app_epoch)
                );
                assert_eq!(received.api_version, 1);
                assert_eq!(received.vm_config, "selector-test");

                for (wrong_root, wrong_app, message) in [
                    (selected.root_epoch + 1, selected.app_epoch, "root epoch"),
                    (selected.root_epoch, selected.app_epoch + 1, "app epoch"),
                ] {
                    let mismatched = AppKeyResponse {
                        root_epoch: wrong_root,
                        app_epoch: wrong_app,
                        ..selected.clone()
                    };
                    *response_body.lock().unwrap() = serde_json::to_string(&mismatched).unwrap();
                    let result = client.get_app_key(root_epoch, app_epoch).await;
                    if (message == "root epoch" && root_epoch.is_some())
                        || (message == "app epoch" && app_epoch.is_some())
                    {
                        assert!(result.unwrap_err().to_string().contains(message));
                    } else {
                        assert!(result.is_ok());
                    }
                }
            }
        }
        *response_body.lock().unwrap() = serde_json::to_string(&response).unwrap();
        let production = Arc::new(AttestationVerifier::new_prod(None).unwrap());
        assert!(
            request_app_keys(url, request(), client_cert(), production, None, &[])
                .await
                .is_err()
        );
        shutdown.notify();
        task.await.unwrap().unwrap();
        assert_eq!(requests.lock().unwrap().len(), 39);
    }

    #[test]
    fn the_returned_root_must_sign_the_actual_rpc_certificate() {
        let root = kms_root();
        let (leaf, _) = kms_rpc_cert(&root, "kms.example");
        let (_, leaf) = x509_parser::pem::parse_x509_pem(leaf.as_bytes()).unwrap();
        validate_kms_root(&leaf.contents, &root.pem_cert).unwrap();
        let unrelated = kms_root();
        assert!(validate_kms_root(&leaf.contents, &unrelated.pem_cert).is_err());
        assert!(validate_kms_root(&leaf.contents, "not a certificate").is_err());
        assert!(validate_kms_root(b"not a certificate", &root.pem_cert).is_err());

        let (app_leaf, _) = app_cert(&root, &[0xa1; 20], "kms.example");
        let (_, app_leaf) = x509_parser::pem::parse_x509_pem(app_leaf.as_bytes()).unwrap();
        assert!(validate_kms_root(&app_leaf.contents, &root.pem_cert).is_err());
    }

    #[rocket::post("/GetMeta")]
    fn get_meta() -> &'static str {
        r#"{"ca_cert":"served ca cert"}"#
    }

    /// Serve `GetMeta` over TLS with `(cert, key)` and query it through the
    /// guest's KMS client, pinning `root`.
    async fn get_meta_from(root: &CaCert, (cert, key): (String, String)) -> Result<String> {
        let dir = tempfile::tempdir().expect("tempdir");
        let cert_path = dir.path().join("server.crt");
        let key_path = dir.path().join("server.key");
        std::fs::write(&cert_path, cert).expect("write cert");
        std::fs::write(&key_path, key).expect("write key");
        let figment = rocket::Config::figment()
            .merge(("port", 0))
            .merge(("address", "127.0.0.1"))
            .merge(("log_level", "off"))
            .merge(("shutdown.ctrlc", false))
            .merge(("tls.certs", cert_path))
            .merge(("tls.key", key_path));
        let (port_tx, port_rx) = tokio::sync::oneshot::channel();
        let port_tx = std::sync::Mutex::new(Some(port_tx));
        let rocket = rocket::custom(figment)
            .mount("/", rocket::routes![get_meta])
            .attach(rocket::fairing::AdHoc::on_liftoff("port", move |rocket| {
                let port = rocket.endpoints().find_map(|e| e.port());
                if let Some(tx) = port_tx.lock().unwrap().take() {
                    let _ = tx.send(port);
                }
                Box::pin(async {})
            }))
            .ignite()
            .await
            .expect("ignite");
        let shutdown = rocket.shutdown();
        tokio::spawn(rocket.launch());
        let port = port_rx.await.ok().flatten().expect("bound port");

        let client_key = p256_key();
        let client_cert = CertRequest::builder()
            .subject("guest")
            .key(&client_key)
            .usage_client_auth(true)
            .build()
            .self_signed()
            .expect("client cert");
        let client = kms_client(
            format!("https://127.0.0.1:{port}"),
            root.pem_cert.clone(),
            client_cert.pem(),
            client_key.serialize_pem(),
            Arc::new(AttestationVerifier::new_prod(None).expect("verifier")),
        )?;
        let result = client.get_meta().await.map(|meta| meta.ca_cert);
        shutdown.notify();
        result
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_app_certificate_is_not_accepted_as_the_kms() {
        let root = kms_root();
        let err = get_meta_from(&root, app_cert(&root, &[0xa1; 20], "127.0.0.1"))
            .await
            .expect_err("an app's certificate must not authenticate the KMS");
        assert!(
            format!("{err:#}").contains("server certificate does not match the pinned issuer"),
            "unexpected error: {err:#}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_kms_rpc_certificate_is_accepted() {
        let root = kms_root();
        let ca_cert = get_meta_from(&root, kms_rpc_cert(&root, "127.0.0.1"))
            .await
            .expect("the KMS's own certificate must be accepted");
        assert_eq!(ca_cert, "served ca cert");
    }

    fn sign_cert_status_err(status: u16) -> anyhow::Error {
        let raw = anyhow::Error::new(ra_rpc::RpcStatusError { status })
            .context("Request failed with status");
        tag_kms_sign_cert_error(raw)
    }

    #[test]
    fn deterministic_kms_failures_match_tagged_sign_cert_status_only() {
        assert_eq!(
            kms_failure_kind(&sign_cert_status_err(ra_rpc::CODE_UNPROCESSABLE)),
            Some(KmsFailureKind::InvalidQuote)
        );
        assert_eq!(
            kms_failure_kind(&sign_cert_status_err(ra_rpc::CODE_FORBIDDEN)),
            Some(KmsFailureKind::Denied)
        );
        assert!(kms_failure_kind(&sign_cert_status_err(ra_rpc::CODE_UNAVAILABLE)).is_none());
        // A bare RpcStatusError from a non-SignCert RPC (e.g. gateway Info/RegisterCvm)
        // must not be treated as a KMS verdict.
        let gateway_err = anyhow::Error::new(ra_rpc::RpcStatusError {
            status: ra_rpc::CODE_FORBIDDEN,
        });
        assert!(kms_failure_kind(&gateway_err).is_none());
        assert!(kms_failure_kind(&anyhow::anyhow!(
            "invalid quote: V1 runtime event name \"tee-proxy:heads\" must not contain ':'"
        ))
        .is_none());
        assert!(kms_failure_kind(&anyhow::anyhow!(
            "HTTP status server error (502 Bad Gateway)"
        ))
        .is_none());
    }

    #[test]
    fn deterministic_backoff_blocks_until_the_delay_elapses() {
        let mut backoff = ErrorBackoff::default();
        backoff.check().unwrap();
        backoff.record_failure(&anyhow::anyhow!("connection refused"));
        backoff.check().unwrap();
        backoff.record_failure(&sign_cert_status_err(ra_rpc::CODE_UNPROCESSABLE));
        backoff.quote.check().unwrap_err();
        backoff.deny.check().unwrap();
        let err = backoff.check().unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("cached cooldown"), "{msg}");
        assert!(msg.contains("remaining"), "{msg}");
        backoff.record_failure(&sign_cert_status_err(ra_rpc::CODE_FORBIDDEN));
        backoff.deny.check().unwrap_err();
        backoff.record_success();
        backoff.check().unwrap();
    }

    #[test]
    fn concurrent_failures_in_one_window_do_not_escalate() {
        let mut backoff = ErrorBackoff::default();
        backoff.record_failure(&sign_cert_status_err(ra_rpc::CODE_UNPROCESSABLE));
        for _ in 0..8 {
            backoff.record_failure(&sign_cert_status_err(ra_rpc::CODE_UNPROCESSABLE));
        }
        // Expire the first 30s window and record one more failure; if the 8
        // in-window failures did not escalate, the next window is 60s (<= 60s),
        // not 30s * 2^8 = 3600s.
        backoff.quote.next_attempt = Some(Instant::now() - Duration::from_secs(1));
        backoff.record_failure(&sign_cert_status_err(ra_rpc::CODE_UNPROCESSABLE));
        let msg = backoff.check().unwrap_err().to_string();
        assert!(
            msg.contains("59s remaining") || msg.contains("60s remaining"),
            "{msg}"
        );
    }
}
