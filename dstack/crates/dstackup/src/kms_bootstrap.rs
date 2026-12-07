// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! Post-bootstrap attested KMS root-epoch verification for `dstackup install`.
//!
//! After the single-node KMS CVM finishes `auto_bootstrap_domain`, `dstackup`
//! queries `KMS.GetMeta` over the loopback port forward, verifies both the live
//! `kms:rpc` TLS certificate and the embedded `bootstrap_info` attestation
//! against built-in hardware roots, checks that `report_data` commits to the
//! epoch-0 `(ca_pubkey, k256_pubkey)` pair, binds the live TLS endpoint's
//! attested `app_id` to `bootstrap_info`, and verifies the attested KMS
//! identity (`app_id`, `compose_hash`, and hardware-measured OS image binding)
//! before writing `kmsContractAddr` and `rootEpochs[0]` into
//! `auth-allowlist.json`.

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use dstack_attest::attestation::{
    AttestationVerifier, DstackVerifiedReport, VerifiedAttestation, VersionedAttestation,
};
use dstack_cli_core::config::{norm_hex, RegisteredKmsRoot};
use dstack_cli_core::host::Platform;
use dstack_cli_core::vmm::Vmm;
use dstack_kms_rpc::{kms_client::KmsClient, GetMetaResponse};
use dstack_mr::TdxMeasurements;
use dstack_types::TdxAttestationVariant;
use ra_rpc::client::RaClientConfig;
use ra_tls::traits::CertExt;
use sha3::{Digest, Keccak256};
use x509_parser::prelude::{FromDer, SubjectPublicKeyInfo, X509Certificate};

const KMS_RPC_CERT_USAGE: &str = "kms:rpc";

/// Expected identity of the KMS CVM being bootstrapped on this host.
#[derive(Debug, Clone)]
pub(crate) struct ExpectedKms<'a> {
    pub platform: Platform,
    /// Expected 20-byte KMS app ID (hex, with or without `0x`).
    pub app_id: &'a str,
    /// Expected 32-byte KMS compose hash (hex, with or without `0x`).
    pub compose_hash: &'a str,
    /// Expected 32-byte OS image hash (hex, with or without `0x`), unless
    /// `--allow-unpinned-image` was explicitly requested.
    pub os_image_hash: Option<&'a str>,
    /// Local guest OS image directory, required when verifying legacy TDX
    /// measurements against the pinned image files.
    pub image_dir: Option<&'a Path>,
}

/// Verified RA-TLS peer certificate captured during a `KMS.GetMeta` call.
#[derive(Debug, Clone, Copy)]
pub(crate) struct VerifiedPeerCert<'a> {
    pub cert_der: &'a [u8],
    /// Lowercase 40-char hex `app_id` extracted from the peer certificate's
    /// verified RA-TLS attestation.
    pub attested_app_id: &'a str,
}

struct CapturedPeerCert {
    cert_der: Vec<u8>,
    attested_app_id: String,
}

impl CapturedPeerCert {
    fn as_ref(&self) -> VerifiedPeerCert<'_> {
        VerifiedPeerCert {
            cert_der: &self.cert_der,
            attested_app_id: &self.attested_app_id,
        }
    }
}

/// Verified root-epoch-0 registration material extracted from KMS bootstrap
/// evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedKmsBootstrap {
    /// Lowercase 40-char hex KMS app ID (`kmsContractAddr` without `0x`).
    pub kms_app_id: String,
    /// DER-encoded SubjectPublicKeyInfo of the epoch-0 root CA key.
    pub ca_pubkey: Vec<u8>,
    /// SEC1 compressed secp256k1 public key of epoch 0.
    pub k256_pubkey: Vec<u8>,
}

/// Report data committed by `dstack-kms` when attesting freshly generated root
/// keys. The `"genereted"` spelling is part of the released protocol format.
pub(crate) fn generated_keys_report_data(ca_pubkey: &[u8], k256_pubkey: &[u8]) -> [u8; 64] {
    let content = format!(
        "dstack-kms-genereted-keys-v1:{};{};",
        hex::encode(ca_pubkey),
        hex::encode(k256_pubkey)
    );
    let digest: [u8; 32] = Keccak256::digest(content.as_bytes()).into();
    let mut padded = [0u8; 64];
    padded[..32].copy_from_slice(&digest);
    padded
}

/// Poll `KMS.GetMeta` on `kms_url` until the bootstrapped KMS serves its
/// attested `bootstrap_info`, then cryptographically verify the bootstrap
/// evidence and return the material to record in `auth-allowlist.json`.
pub(crate) async fn wait_and_verify_kms_bootstrap(
    vmm: &Vmm,
    vm_id: &str,
    kms_url: &str,
    expected: &ExpectedKms<'_>,
    timeout: Duration,
) -> Result<VerifiedKmsBootstrap> {
    let (meta, peer, verifier) =
        poll_kms_get_meta(vmm, vm_id, kms_url, expected.platform, timeout).await?;
    verify_kms_bootstrap(&meta, Some(peer.as_ref()), expected, &verifier).await
}

/// Poll `KMS.GetMeta` on `kms_url` for an already-registered KMS CVM and check
/// that its live RA-TLS identity, active root CA cert, and k256 key match the
/// active root epoch recorded in `auth-allowlist.json`.
pub(crate) async fn wait_and_verify_registered_kms(
    vmm: &Vmm,
    vm_id: &str,
    kms_url: &str,
    platform: Platform,
    registered: &RegisteredKmsRoot,
    timeout: Duration,
) -> Result<()> {
    let (meta, peer, _) = poll_kms_get_meta(vmm, vm_id, kms_url, platform, timeout).await?;
    verify_registered_kms_meta(&meta, peer.as_ref(), registered)
}

async fn poll_kms_get_meta(
    vmm: &Vmm,
    vm_id: &str,
    kms_url: &str,
    platform: Platform,
    timeout: Duration,
) -> Result<(GetMetaResponse, CapturedPeerCert, Arc<AttestationVerifier>)> {
    let verifier = Arc::new(
        AttestationVerifier::new_prod(None)
            .context("initializing attestation verifier for KMS bootstrap")?,
    );
    let prpc_url = format!("{}/prpc", kms_url.trim_end_matches('/'));
    let peer_cert: Arc<Mutex<Option<CapturedPeerCert>>> = Arc::new(Mutex::new(None));
    let captured = peer_cert.clone();
    let ra_client = RaClientConfig::builder()
        .remote_uri(prpc_url)
        .tls_skip_ca_verification(true)
        .tls_built_in_root_certs(false)
        .attestation_verifier(verifier.clone())
        .cert_validator(Box::new(move |info| {
            let info = info.context("missing KMS server certificate")?;
            let Some(attestation) = info.attestation else {
                bail!("KMS server certificate has no verified attestation");
            };
            verify_platform_report(&attestation, platform)?;
            let app_info = attestation
                .decode_app_info(false)
                .context("decoding KMS app info from server certificate attestation")?;
            if app_info.app_id.len() != 20 {
                bail!(
                    "attested KMS server certificate app_id must be 20 bytes, got {}",
                    app_info.app_id.len()
                );
            }
            let Some(usage) = info.special_usage.as_deref() else {
                bail!("KMS server certificate is missing special usage");
            };
            if usage != KMS_RPC_CERT_USAGE {
                bail!("unexpected KMS server certificate usage: {usage}");
            }
            *captured
                .lock()
                .map_err(|_| anyhow!("KMS certificate lock poisoned"))? = Some(CapturedPeerCert {
                cert_der: info.cert_der,
                attested_app_id: hex::encode(&app_info.app_id),
            });
            Ok(())
        }))
        .build()
        .into_client()
        .context("creating KMS RA-TLS client")?;
    let client = KmsClient::new(ra_client);

    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_err: Option<String>;
    loop {
        if let Ok(mut guard) = peer_cert.lock() {
            *guard = None;
        }
        match client.get_meta().await {
            Ok(meta) => {
                let peer = peer_cert
                    .lock()
                    .map_err(|_| anyhow!("KMS certificate lock poisoned"))?
                    .take()
                    .context("missing KMS TLS peer certificate")?;
                return Ok((meta, peer, verifier));
            }
            Err(err) => {
                last_err = Some(format!("{err:#}"));
                if let Ok(status) = vmm.status().await {
                    if let Some(vm) = status.vms.iter().find(|vm| vm.id == vm_id) {
                        if matches!(vm.status.as_str(), "exited" | "stopped" | "removing") {
                            bail!(
                                "KMS CVM {vm_id} stopped ({}) before GetMeta became ready: {}",
                                vm.status,
                                last_err.as_deref().unwrap_or("unknown error")
                            );
                        }
                        if !vm.boot_error.trim().is_empty() {
                            bail!(
                                "KMS CVM {vm_id} reported boot error: {}",
                                vm.boot_error.trim()
                            );
                        }
                    }
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            bail!(
                "KMS did not become ready within {}s (last error: {})",
                timeout.as_secs(),
                last_err.as_deref().unwrap_or("timeout")
            );
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

fn verify_platform_report(verified: &VerifiedAttestation, expected: Platform) -> Result<()> {
    match expected {
        Platform::Tdx => {
            if !matches!(verified.report, DstackVerifiedReport::DstackTdx(_)) {
                bail!(
                    "expected a TDX KMS attestation, got {:?}",
                    verified.quote.variant()
                );
            }
        }
        Platform::AmdSevSnp => {
            if !matches!(verified.report, DstackVerifiedReport::DstackAmdSevSnp(_)) {
                bail!(
                    "expected an AMD SEV-SNP KMS attestation, got {:?}",
                    verified.quote.variant()
                );
            }
        }
    }
    Ok(())
}

fn verify_ca_and_peer_cert(
    ca_cert_pem: &str,
    expected_ca_pubkey: &[u8],
    peer_cert_der: Option<&[u8]>,
) -> Result<()> {
    if ca_cert_pem.is_empty() {
        bail!("KMS GetMeta returned empty ca_cert");
    }
    let (_, ca_spki) = SubjectPublicKeyInfo::from_der(expected_ca_pubkey)
        .context("KMS root ca_pubkey is not valid SubjectPublicKeyInfo DER")?;
    let (_, root_pem) = x509_parser::pem::parse_x509_pem(ca_cert_pem.as_bytes())
        .context("invalid KMS root CA PEM in GetMeta")?;
    let root = root_pem
        .parse_x509()
        .context("invalid KMS root CA certificate in GetMeta")?;
    if !root.is_ca() {
        bail!("KMS GetMeta ca_cert is not a CA certificate");
    }
    if !root.validity().is_valid() {
        bail!("KMS GetMeta ca_cert is expired or not yet valid");
    }
    if root.public_key().raw != expected_ca_pubkey {
        bail!("KMS GetMeta ca_cert public key does not match expected ca_pubkey");
    }

    if let Some(cert_der) = peer_cert_der {
        let (_, leaf) =
            X509Certificate::from_der(cert_der).context("invalid KMS TLS peer certificate")?;
        if leaf.is_ca() {
            bail!("KMS TLS peer certificate must not be a CA certificate");
        }
        if !leaf.validity().is_valid() {
            bail!("KMS TLS peer certificate is expired or not yet valid");
        }
        if leaf
            .get_special_usage()
            .context("reading KMS TLS peer certificate usage")?
            .as_deref()
            != Some(KMS_RPC_CERT_USAGE)
        {
            bail!("KMS TLS peer certificate does not have usage `{KMS_RPC_CERT_USAGE}`");
        }
        if leaf.issuer() != root.subject() {
            bail!("KMS TLS peer certificate issuer does not match root CA subject");
        }
        leaf.verify_signature(Some(&ca_spki))
            .context("KMS TLS peer certificate was not signed by expected KMS root CA key")?;
    }
    Ok(())
}

/// Check that a live `KMS.GetMeta` response and its RA-TLS peer certificate
/// match the active KMS identity and root keys registered in
/// `auth-allowlist.json`.
pub(crate) fn verify_registered_kms_meta(
    meta: &GetMetaResponse,
    peer: VerifiedPeerCert<'_>,
    registered: &RegisteredKmsRoot,
) -> Result<()> {
    let peer_app_id = norm_hex(peer.attested_app_id);
    let expected_app_id = norm_hex(&registered.kms_app_id);
    if peer_app_id != expected_app_id {
        bail!(
            "running KMS attested app_id 0x{peer_app_id} does not match registered \
             kmsContractAddr 0x{expected_app_id} in auth-allowlist.json"
        );
    }
    if meta.k256_pubkey != registered.k256_pubkey {
        bail!(
            "running KMS GetMeta k256_pubkey does not match registered rootEpochs[{}] in \
             auth-allowlist.json",
            registered.current_epoch
        );
    }
    verify_ca_and_peer_cert(&meta.ca_cert, &registered.ca_pubkey, Some(peer.cert_der))
        .with_context(|| {
            format!(
                "running KMS certificates do not match registered rootEpochs[{}] in \
                 auth-allowlist.json",
                registered.current_epoch
            )
        })?;
    Ok(())
}

/// Cryptographically verify a `KMS.GetMeta` response's `bootstrap_info` and
/// optional TLS peer certificate before registering `kmsContractAddr` and
/// `rootEpochs[0]`.
pub(crate) async fn verify_kms_bootstrap(
    meta: &GetMetaResponse,
    peer: Option<VerifiedPeerCert<'_>>,
    expected: &ExpectedKms<'_>,
    verifier: &AttestationVerifier,
) -> Result<VerifiedKmsBootstrap> {
    let bootstrap = meta.bootstrap_info.as_ref().context(
        "KMS GetMeta returned no bootstrap_info attestation \
         (requires KMS 0.6+ with attested bootstrap)",
    )?;
    if bootstrap.ca_pubkey.is_empty() {
        bail!("KMS bootstrap_info has empty ca_pubkey");
    }
    if bootstrap.k256_pubkey.is_empty() {
        bail!("KMS bootstrap_info has empty k256_pubkey");
    }
    if bootstrap.attestation.is_empty() {
        bail!("KMS bootstrap_info has empty attestation");
    }
    if bootstrap.k256_pubkey != meta.k256_pubkey {
        bail!("KMS GetMeta k256_pubkey does not match bootstrap_info.k256_pubkey");
    }

    verify_ca_and_peer_cert(
        &meta.ca_cert,
        &bootstrap.ca_pubkey,
        peer.map(|p| p.cert_der),
    )?;

    let versioned = VersionedAttestation::from_bytes(&bootstrap.attestation)
        .context("decoding KMS bootstrap attestation")?;
    let verified = versioned
        .into_v1()
        .verify(verifier)
        .await
        .context("KMS bootstrap attestation verification failed")?;

    verify_platform_report(&verified, expected.platform)?;

    let expected_rd = generated_keys_report_data(&bootstrap.ca_pubkey, &bootstrap.k256_pubkey);
    if verified.report_data != expected_rd {
        bail!("KMS bootstrap attestation report_data does not match bootstrap_info public keys");
    }

    let app_info = verified
        .decode_app_info(false)
        .context("decoding KMS app info from bootstrap attestation")?;
    if app_info.app_id.len() != 20 {
        bail!(
            "attested KMS app_id must be 20 bytes, got {}",
            app_info.app_id.len()
        );
    }
    if app_info.compose_hash.len() != 32 {
        bail!(
            "attested KMS compose_hash must be 32 bytes, got {}",
            app_info.compose_hash.len()
        );
    }

    let kms_app_id = hex::encode(&app_info.app_id);
    if norm_hex(&kms_app_id) != norm_hex(expected.app_id) {
        bail!(
            "attested KMS app_id 0x{kms_app_id} does not match expected 0x{}",
            norm_hex(expected.app_id)
        );
    }

    if let Some(peer) = peer {
        let peer_app_id = norm_hex(peer.attested_app_id);
        if peer_app_id != norm_hex(&kms_app_id) {
            bail!(
                "KMS TLS peer certificate attested app_id 0x{peer_app_id} does not match \
                 bootstrap_info app_id 0x{kms_app_id}"
            );
        }
    }

    let attested_compose_hash = hex::encode(&app_info.compose_hash);
    if norm_hex(&attested_compose_hash) != norm_hex(expected.compose_hash) {
        bail!(
            "attested KMS compose_hash 0x{attested_compose_hash} does not match expected 0x{}",
            norm_hex(expected.compose_hash)
        );
    }

    if let Some(expected_os_image) = expected.os_image_hash {
        let verified_os_image = match &verified.report {
            DstackVerifiedReport::DstackAmdSevSnp(report) => {
                let binding = dstack_mr::sev::verify_sev_launch(
                    &report.measurement,
                    &report.host_data,
                    &verified.config,
                )
                .context("verifying AMD SEV-SNP launch measurement for KMS")?;
                hex::encode(&binding.os_image_hash)
            }
            DstackVerifiedReport::DstackTdx(_) => {
                verify_tdx_os_image(&verified, expected.image_dir)?
            }
            _ => bail!(
                "unsupported KMS attestation quote variant: {:?}",
                verified.quote.variant()
            ),
        };
        if norm_hex(&verified_os_image) != norm_hex(expected_os_image) {
            bail!(
                "attested KMS os_image_hash 0x{verified_os_image} does not match pinned 0x{}",
                norm_hex(expected_os_image)
            );
        }
    }

    Ok(VerifiedKmsBootstrap {
        kms_app_id,
        ca_pubkey: bootstrap.ca_pubkey.clone(),
        k256_pubkey: bootstrap.k256_pubkey.clone(),
    })
}

/// Cryptographically bind a TDX KMS attestation's `vm_config.os_image_hash` to
/// the hardware-signed `MRTD` and `RTMR[0..=2]` registers.
///
/// - For `TdxAttestationVariant::Lite`, verifies the embedded `tdx_measurement`
///   document and ACPI table digests via [`dstack_mr::tdx::verify_tdx_lite_os`].
/// - For `TdxAttestationVariant::Legacy`, verifies `sha256sum.txt` in the local
///   guest image directory and recomputes expected MRs from its `metadata.json`
///   artifacts via [`dstack_mr::Machine`].
fn verify_tdx_os_image(verified: &VerifiedAttestation, image_dir: Option<&Path>) -> Result<String> {
    let report = verified
        .report
        .tdx_report()
        .context("missing TDX report in KMS bootstrap attestation")?
        .report
        .as_td10()
        .context("decoding TDX 1.0 report in KMS bootstrap attestation")?;
    let verified_mrs = TdxMeasurements {
        mrtd: report.mr_td.to_vec(),
        rtmr0: report.rt_mr0.to_vec(),
        rtmr1: report.rt_mr1.to_vec(),
        rtmr2: report.rt_mr2.to_vec(),
    };
    let vm_config = verified
        .decode_vm_config(&verified.config)
        .context("decoding KMS vm_config from bootstrap attestation")?;
    match vm_config.tdx_attestation_variant {
        TdxAttestationVariant::Lite => {
            let tdx_quote = verified
                .tdx_quote()
                .context("missing TDX quote in KMS bootstrap attestation")?;
            dstack_mr::tdx::verify_tdx_lite_os(&verified_mrs, &tdx_quote.event_log, &vm_config)
                .context("verifying TDX lite OS image measurements for KMS")?;
        }
        TdxAttestationVariant::Legacy => {
            let image_dir = image_dir.context(
                "legacy TDX OS image verification requires the local guest image directory",
            )?;
            let sha256sum_path = image_dir.join("sha256sum.txt");
            let sha256sum_doc = fs::read_to_string(&sha256sum_path)
                .with_context(|| format!("reading {}", sha256sum_path.display()))?;
            let local_digest = dstack_types::image_hash_from_sha256sum(sha256sum_doc.as_bytes());
            if vm_config.os_image_hash != local_digest {
                bail!(
                    "KMS vm_config os_image_hash 0x{} does not match local sha256sum.txt digest 0x{}",
                    hex::encode(&vm_config.os_image_hash),
                    hex::encode(local_digest)
                );
            }
            let meta_path = image_dir.join("metadata.json");
            let image_info: dstack_types::ImageInfo = serde_json::from_str(
                &fs::read_to_string(&meta_path)
                    .with_context(|| format!("reading {}", meta_path.display()))?,
            )
            .with_context(|| format!("parsing {}", meta_path.display()))?;
            let fw_path = image_dir.join(&image_info.bios).display().to_string();
            let kernel_path = image_dir.join(&image_info.kernel).display().to_string();
            let initrd_path = image_dir.join(&image_info.initrd).display().to_string();
            let kernel_cmdline = dstack_mr::tdx::measured_kernel_cmdline(&image_info.cmdline);
            let expected_mrs = dstack_mr::Machine::builder()
                .cpu_count(vm_config.cpu_count)
                .memory_size(vm_config.memory_size)
                .firmware(&fw_path)
                .kernel(&kernel_path)
                .initrd(&initrd_path)
                .kernel_cmdline(&kernel_cmdline)
                .root_verity(true)
                .hotplug_off(vm_config.hotplug_off)
                .maybe_two_pass_add_pages(vm_config.qemu_single_pass_add_pages)
                .normalized_setup_header(image_info.kernel_header_normalized)
                .maybe_pic(vm_config.pic)
                .maybe_qemu_version(vm_config.qemu_version.clone())
                .maybe_pci_hole64_size(if vm_config.pci_hole64_size > 0 {
                    Some(vm_config.pci_hole64_size)
                } else {
                    None
                })
                .hugepages(vm_config.hugepages)
                .numa_nodes(&vm_config.numa_nodes)
                .num_gpus(vm_config.num_gpus)
                .num_nics(vm_config.num_nics)
                .num_verity_volumes(vm_config.num_verity_volumes)
                .extra_root_devices(&vm_config.extra_root_devices)
                .swtpm(vm_config.swtpm)
                .num_nvswitches(vm_config.num_nvswitches)
                .host_share_mode(vm_config.host_share_mode.clone())
                .ovmf_variant(vm_config.ovmf_variant.unwrap_or_default())
                .build()
                .measure()
                .context("computing expected TDX measurements from local guest image")?;
            dstack_mr::tdx::assert_tdx_mrs_eq(&expected_mrs, &verified_mrs)
                .context("TDX KMS bootstrap measurements do not match local guest image")?;
        }
    }
    if vm_config.os_image_hash.is_empty() {
        bail!("attested KMS bootstrap evidence does not carry os_image_hash");
    }
    Ok(hex::encode(&vm_config.os_image_hash))
}

#[cfg(test)]
mod tests {
    use super::*;
    use dstack_attest::attestation::{
        Attestation, AttestationQuote, AttestationVerifierConfig, CollateralUrls, RootCaPaths,
        SnpQuote, TdxQuote,
    };
    use dstack_attest::ccel::TdxEvent;
    use dstack_kms_rpc::BootstrapResponse;
    use dstack_mr::sev::{
        compute_expected_measurement, sev_os_image_measurement_from_input, MeasurementInput,
        OvmfSectionParam, SnpMeasurementDocument,
    };
    use dstack_types::mr_config::MrConfigV3;
    use dstack_types::{KeyProviderKind, VmConfig};
    use ra_tls::cert::CertRequest;
    use ra_tls::rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
    use sha2::{Sha256, Sha384};

    struct SnpFixture {
        meta: GetMetaResponse,
        peer_cert_der: Vec<u8>,
        app_id: String,
        compose_hash: String,
        os_image_hash: String,
        verifier: AttestationVerifier,
        _server: tokio::task::JoinHandle<()>,
        _dir: tempfile::TempDir,
    }

    async fn build_snp_fixture() -> SnpFixture {
        let dir = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let state = Arc::new(
            mock_attestation::server::MockCollateralState::from_seed([0x42; 32], &base_url)
                .unwrap(),
        );
        let gen = state.sev_snp.clone();
        let root_path = dir.path().join("sev-snp-root.pem");
        std::fs::write(&root_path, gen.root_ca_pem()).unwrap();
        let server = tokio::spawn(async move {
            let _ = mock_attestation::server::serve_listener(listener, state).await;
        });
        let verifier = AttestationVerifier::load(&AttestationVerifierConfig {
            insecure_allow_external_trust_anchors: true,
            root_ca: RootCaPaths {
                sev_snp_milan: Some(root_path),
                ..Default::default()
            },
            urls: CollateralUrls {
                amd_kds: Some(format!("{base_url}/vcek/v1")),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = CertRequest::builder()
            .org_name("Dstack")
            .subject("Dstack KMS CA")
            .ca_level(1)
            .key(&ca_key)
            .build()
            .self_signed()
            .unwrap();
        let rpc_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let rpc_cert = CertRequest::builder()
            .subject("10.0.2.2")
            .special_usage(KMS_RPC_CERT_USAGE)
            .key(&rpc_key)
            .build()
            .signed_by(&ca_cert, &ca_key)
            .unwrap();

        let ca_pubkey = ca_key.public_key_der();
        let k256_pubkey = vec![0x02; 33];
        let compose_hash_bytes = [0xaa; 32];
        let app_id_bytes = [0xaa; 20];

        let mr_config = MrConfigV3::new(
            app_id_bytes.to_vec(),
            compose_hash_bytes.to_vec(),
            None,
            KeyProviderKind::SevSnp,
            Vec::new(),
            vec![0x11; 20],
        );
        let mr_config_doc = mr_config.to_canonical_json();
        let host_data = MrConfigV3::snp_host_data_from_document(&mr_config_doc);

        let rootfs_hash = "33".repeat(32);
        let input = MeasurementInput {
            base_cmdline: format!("console=ttyS0 dstack.rootfs_hash={rootfs_hash}"),
            ovmf_hash: "44".repeat(48),
            kernel_hash: "55".repeat(32),
            initrd_hash: "66".repeat(32),
            sev_hashes_table_gpa: 0x80_1000,
            sev_es_reset_eip: 0xffff_fff0,
            vcpus: 4,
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
        };
        let image_cbor = sev_os_image_measurement_from_input(&input)
            .unwrap()
            .to_cbor_vec();
        let checksum_file = format!(
            "{}  {}\n",
            hex::encode(Sha256::digest(&image_cbor)),
            dstack_types::SNP_MEASUREMENT_FILENAME
        )
        .into_bytes();
        let os_image_hash_bytes = dstack_types::image_hash_from_sha256sum(&checksum_file);
        let measurement_doc = SnpMeasurementDocument {
            checksum_file,
            measurement: image_cbor,
            vcpus: input.vcpus,
            vcpu_type: input.vcpu_type.clone(),
            guest_features: input.guest_features,
        };
        let launch_measurement = compute_expected_measurement(&input).unwrap();
        let vm_config = serde_json::json!({
            "os_image_hash": hex::encode(os_image_hash_bytes),
            "mr_config": mr_config_doc,
            "sev_snp_measurement": serde_json::to_string(&measurement_doc).unwrap(),
        })
        .to_string();

        let report_data = generated_keys_report_data(&ca_pubkey, &k256_pubkey);
        let evidence = gen
            .attest_with_measurement(report_data, host_data, launch_measurement)
            .unwrap();
        let attestation = Attestation {
            quote: AttestationQuote::DstackAmdSevSnp(SnpQuote {
                report: evidence.report,
                cert_chain: evidence.cert_chain,
                mr_config: mr_config_doc,
            }),
            runtime_events: vec![],
            report_data,
            config: vm_config,
            report: (),
        }
        .into_versioned()
        .to_bytes()
        .unwrap();

        let meta = GetMetaResponse {
            ca_cert: ca_cert.pem(),
            k256_pubkey: k256_pubkey.clone(),
            bootstrap_info: Some(BootstrapResponse {
                ca_pubkey,
                k256_pubkey,
                attestation,
            }),
            ..Default::default()
        };

        SnpFixture {
            meta,
            peer_cert_der: rpc_cert.der().to_vec(),
            app_id: hex::encode(app_id_bytes),
            compose_hash: hex::encode(compose_hash_bytes),
            os_image_hash: hex::encode(os_image_hash_bytes),
            verifier,
            _server: server,
            _dir: dir,
        }
    }

    fn replay_rtmr(events: &[TdxEvent], imr: u32) -> [u8; 48] {
        let mut rtmr = [0u8; 48];
        for event in events.iter().filter(|e| e.imr == imr) {
            let mut hasher = Sha384::new();
            hasher.update(rtmr);
            hasher.update(&event.digest);
            rtmr = hasher.finalize().into();
        }
        rtmr
    }

    struct TdxLiteFixture {
        meta: GetMetaResponse,
        peer_cert_der: Vec<u8>,
        app_id: String,
        compose_hash: String,
        os_image_hash: String,
        events: Vec<TdxEvent>,
        vm_config: VmConfig,
        mrtd: [u8; 48],
        rtmrs: [[u8; 48]; 4],
        tdx_gen: Arc<mock_attestation::tdx::TdxGenerator>,
        verifier: AttestationVerifier,
        _server: tokio::task::JoinHandle<()>,
        _dir: tempfile::TempDir,
    }

    async fn build_tdx_lite_fixture() -> TdxLiteFixture {
        #[derive(serde::Deserialize)]
        struct RawGetQuoteFixture {
            quote: String,
            event_log: String,
            vm_config: String,
        }

        let dir = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let state = Arc::new(
            mock_attestation::server::MockCollateralState::from_seed([0x24; 32], &base_url)
                .unwrap(),
        );
        let tdx_gen = state.tdx.clone();
        let root_path = dir.path().join("tdx-root.pem");
        std::fs::write(&root_path, tdx_gen.root_ca_pem()).unwrap();
        let server = tokio::spawn(async move {
            let _ = mock_attestation::server::serve_listener(listener, state).await;
        });
        let verifier = AttestationVerifier::load(&AttestationVerifierConfig {
            insecure_allow_external_trust_anchors: true,
            root_ca: RootCaPaths {
                tdx: Some(root_path),
                ..Default::default()
            },
            urls: CollateralUrls {
                pccs: Some(base_url),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();

        let raw: RawGetQuoteFixture = serde_json::from_str(include_str!(
            "../../../verifier/fixtures/tdx-lite-getquote.json"
        ))
        .unwrap();
        let events: Vec<TdxEvent> = serde_json::from_str(&raw.event_log).unwrap();
        let vm_config: VmConfig = serde_json::from_str(&raw.vm_config).unwrap();
        // Extract MRTD and RTMR[0..=3] from the TDX v4 quote body (header is 48 bytes;
        // TDReport10 places MRTD at +136 and RTMR0..3 at +328..+520).
        let quote_bytes = hex::decode(&raw.quote).unwrap();
        let mrtd: [u8; 48] = quote_bytes[184..232].try_into().unwrap();
        let rtmrs = [
            quote_bytes[376..424].try_into().unwrap(),
            quote_bytes[424..472].try_into().unwrap(),
            quote_bytes[472..520].try_into().unwrap(),
            quote_bytes[520..568].try_into().unwrap(),
        ];
        assert_eq!(rtmrs[3], replay_rtmr(&events, 3));

        let app_id = hex::encode(
            &events
                .iter()
                .find(|e| e.imr == 3 && e.event == "app-id")
                .unwrap()
                .event_payload,
        );
        let compose_hash = hex::encode(
            &events
                .iter()
                .find(|e| e.imr == 3 && e.event == "compose-hash")
                .unwrap()
                .event_payload,
        );
        let os_image_hash = hex::encode(&vm_config.os_image_hash);

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = CertRequest::builder()
            .org_name("Dstack")
            .subject("Dstack KMS CA")
            .ca_level(1)
            .key(&ca_key)
            .build()
            .self_signed()
            .unwrap();
        let rpc_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let rpc_cert = CertRequest::builder()
            .subject("10.0.2.2")
            .special_usage(KMS_RPC_CERT_USAGE)
            .key(&rpc_key)
            .build()
            .signed_by(&ca_cert, &ca_key)
            .unwrap();

        let ca_pubkey = ca_key.public_key_der();
        let k256_pubkey = vec![0x02; 33];
        let report_data = generated_keys_report_data(&ca_pubkey, &k256_pubkey);
        let runtime_events: Vec<_> = events.iter().filter_map(|e| e.to_runtime_event()).collect();
        let evidence = tdx_gen
            .attest_with_measurements(report_data, mrtd, rtmrs)
            .unwrap();
        let attestation = Attestation {
            quote: AttestationQuote::DstackTdx(TdxQuote {
                quote: evidence.quote,
                event_log: events.clone(),
            }),
            runtime_events,
            report_data,
            config: raw.vm_config,
            report: (),
        }
        .into_versioned()
        .to_bytes()
        .unwrap();

        let meta = GetMetaResponse {
            ca_cert: ca_cert.pem(),
            k256_pubkey: k256_pubkey.clone(),
            bootstrap_info: Some(BootstrapResponse {
                ca_pubkey,
                k256_pubkey,
                attestation,
            }),
            ..Default::default()
        };

        TdxLiteFixture {
            meta,
            peer_cert_der: rpc_cert.der().to_vec(),
            app_id,
            compose_hash,
            os_image_hash,
            events,
            vm_config,
            mrtd,
            rtmrs,
            tdx_gen,
            verifier,
            _server: server,
            _dir: dir,
        }
    }

    #[tokio::test]
    async fn verifies_attested_sev_snp_bootstrap_and_rejects_tampering() {
        let fx = build_snp_fixture().await;
        let expected = ExpectedKms {
            platform: Platform::AmdSevSnp,
            app_id: &fx.app_id,
            compose_hash: &fx.compose_hash,
            os_image_hash: Some(&fx.os_image_hash),
            image_dir: None,
        };
        let peer = VerifiedPeerCert {
            cert_der: &fx.peer_cert_der,
            attested_app_id: &fx.app_id,
        };
        let verified = verify_kms_bootstrap(&fx.meta, Some(peer), &expected, &fx.verifier)
            .await
            .expect("valid SNP bootstrap must verify");
        assert_eq!(verified.kms_app_id, fx.app_id);
        assert_eq!(
            verified.ca_pubkey,
            fx.meta.bootstrap_info.as_ref().unwrap().ca_pubkey
        );
        assert_eq!(verified.k256_pubkey, fx.meta.k256_pubkey);

        // Missing bootstrap_info is rejected.
        let mut no_boot = fx.meta.clone();
        no_boot.bootstrap_info = None;
        assert!(
            verify_kms_bootstrap(&no_boot, Some(peer), &expected, &fx.verifier)
                .await
                .is_err()
        );

        // Empty ca_cert is rejected rather than skipping CA and issuer checks.
        let mut no_ca = fx.meta.clone();
        no_ca.ca_cert.clear();
        let err = verify_kms_bootstrap(&no_ca, Some(peer), &expected, &fx.verifier)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("empty ca_cert"), "unexpected error: {err}");

        // Peer TLS cert attested app_id mismatch is rejected.
        let wrong_peer_app = "bb".repeat(20);
        let mismatched_peer = VerifiedPeerCert {
            cert_der: &fx.peer_cert_der,
            attested_app_id: &wrong_peer_app,
        };
        let err = verify_kms_bootstrap(&fx.meta, Some(mismatched_peer), &expected, &fx.verifier)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("peer certificate attested app_id"),
            "unexpected error: {err}"
        );

        // Tampered k256_pubkey breaks report_data binding.
        let mut tampered_key = fx.meta.clone();
        tampered_key.k256_pubkey[0] ^= 0x01;
        tampered_key.bootstrap_info.as_mut().unwrap().k256_pubkey[0] ^= 0x01;
        let err = verify_kms_bootstrap(&tampered_key, Some(peer), &expected, &fx.verifier)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("report_data"), "unexpected error: {err}");

        // Wrong expected app_id, compose_hash, os_image_hash, or platform are rejected.
        let wrong_app_id = "bb".repeat(20);
        let wrong_app = ExpectedKms {
            app_id: &wrong_app_id,
            ..expected.clone()
        };
        assert!(
            verify_kms_bootstrap(&fx.meta, Some(peer), &wrong_app, &fx.verifier)
                .await
                .is_err()
        );

        let wrong_compose_hash = "cc".repeat(32);
        let wrong_compose = ExpectedKms {
            compose_hash: &wrong_compose_hash,
            ..expected.clone()
        };
        assert!(
            verify_kms_bootstrap(&fx.meta, Some(peer), &wrong_compose, &fx.verifier)
                .await
                .is_err()
        );

        let wrong_os_hash = "dd".repeat(32);
        let wrong_os = ExpectedKms {
            os_image_hash: Some(&wrong_os_hash),
            ..expected.clone()
        };
        assert!(
            verify_kms_bootstrap(&fx.meta, Some(peer), &wrong_os, &fx.verifier)
                .await
                .is_err()
        );

        let wrong_platform = ExpectedKms {
            platform: Platform::Tdx,
            ..expected.clone()
        };
        assert!(
            verify_kms_bootstrap(&fx.meta, Some(peer), &wrong_platform, &fx.verifier)
                .await
                .is_err()
        );

        // A peer TLS cert signed by a different CA is rejected.
        let rogue_ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let rogue_ca = CertRequest::builder()
            .org_name("Rogue")
            .subject("Rogue CA")
            .ca_level(1)
            .key(&rogue_ca_key)
            .build()
            .self_signed()
            .unwrap();
        let rogue_rpc_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let rogue_peer_cert = CertRequest::builder()
            .subject("10.0.2.2")
            .special_usage(KMS_RPC_CERT_USAGE)
            .key(&rogue_rpc_key)
            .build()
            .signed_by(&rogue_ca, &rogue_ca_key)
            .unwrap();
        let rogue_peer = VerifiedPeerCert {
            cert_der: rogue_peer_cert.der(),
            attested_app_id: &fx.app_id,
        };
        assert!(
            verify_kms_bootstrap(&fx.meta, Some(rogue_peer), &expected, &fx.verifier)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn verifies_tdx_lite_measurements_and_rejects_unmeasured_or_legacy_mismatch() {
        let fx = build_tdx_lite_fixture().await;
        let expected = ExpectedKms {
            platform: Platform::Tdx,
            app_id: &fx.app_id,
            compose_hash: &fx.compose_hash,
            os_image_hash: Some(&fx.os_image_hash),
            image_dir: None,
        };
        let peer = VerifiedPeerCert {
            cert_der: &fx.peer_cert_der,
            attested_app_id: &fx.app_id,
        };

        let verified = verify_kms_bootstrap(&fx.meta, Some(peer), &expected, &fx.verifier)
            .await
            .expect("valid TDX lite bootstrap must verify");
        assert_eq!(verified.kms_app_id, fx.app_id);

        // Tampering RTMR2 in the hardware quote must fail OS measurement verification
        // even when vm_config.os_image_hash still matches the pinned digest.
        let boot = fx.meta.bootstrap_info.as_ref().unwrap();
        let report_data = generated_keys_report_data(&boot.ca_pubkey, &boot.k256_pubkey);
        let mut bad_rtmrs = fx.rtmrs;
        bad_rtmrs[2][0] ^= 0x01;
        let bad_evidence = fx
            .tdx_gen
            .attest_with_measurements(report_data, fx.mrtd, bad_rtmrs)
            .unwrap();
        let runtime_events: Vec<_> = fx
            .events
            .iter()
            .filter_map(|e| e.to_runtime_event())
            .collect();
        let bad_att = Attestation {
            quote: AttestationQuote::DstackTdx(TdxQuote {
                quote: bad_evidence.quote,
                event_log: fx.events.clone(),
            }),
            runtime_events: runtime_events.clone(),
            report_data,
            config: serde_json::to_string(&fx.vm_config).unwrap(),
            report: (),
        }
        .into_versioned()
        .to_bytes()
        .unwrap();
        let mut bad_meta = fx.meta.clone();
        bad_meta.bootstrap_info.as_mut().unwrap().attestation = bad_att;
        let err = verify_kms_bootstrap(&bad_meta, Some(peer), &expected, &fx.verifier)
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("TDX lite OS image measurements"),
            "unexpected error: {err:#}"
        );

        // Legacy TDX must fail closed when local image_dir is absent or sha256sum.txt mismatches.
        let mut legacy_vm_config = fx.vm_config.clone();
        legacy_vm_config.tdx_attestation_variant = TdxAttestationVariant::Legacy;
        legacy_vm_config.tdx_measurement = None;
        let legacy_evidence = fx
            .tdx_gen
            .attest_with_measurements(report_data, fx.mrtd, fx.rtmrs)
            .unwrap();
        let legacy_att = Attestation {
            quote: AttestationQuote::DstackTdx(TdxQuote {
                quote: legacy_evidence.quote,
                event_log: fx.events.clone(),
            }),
            runtime_events,
            report_data,
            config: serde_json::to_string(&legacy_vm_config).unwrap(),
            report: (),
        }
        .into_versioned()
        .to_bytes()
        .unwrap();
        let mut legacy_meta = fx.meta.clone();
        legacy_meta.bootstrap_info.as_mut().unwrap().attestation = legacy_att;
        let err = verify_kms_bootstrap(&legacy_meta, Some(peer), &expected, &fx.verifier)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("local guest image directory"),
            "unexpected error: {err}"
        );

        let fake_img_dir = tempfile::tempdir().unwrap();
        std::fs::write(fake_img_dir.path().join("sha256sum.txt"), "wrong\n").unwrap();
        let legacy_expected = ExpectedKms {
            image_dir: Some(fake_img_dir.path()),
            ..expected.clone()
        };
        let err = verify_kms_bootstrap(&legacy_meta, Some(peer), &legacy_expected, &fx.verifier)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("sha256sum.txt digest"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn verify_registered_kms_meta_checks_identity_and_active_root_keys() {
        let fx = build_snp_fixture().await;
        let boot = fx.meta.bootstrap_info.as_ref().unwrap();
        let registered = RegisteredKmsRoot {
            kms_app_id: fx.app_id.clone(),
            current_epoch: 0,
            ca_pubkey: boot.ca_pubkey.clone(),
            k256_pubkey: boot.k256_pubkey.clone(),
        };
        let peer = VerifiedPeerCert {
            cert_der: &fx.peer_cert_der,
            attested_app_id: &fx.app_id,
        };

        verify_registered_kms_meta(&fx.meta, peer, &registered).unwrap();

        // Wrong attested app_id is rejected.
        let wrong_id = "bb".repeat(20);
        assert!(verify_registered_kms_meta(
            &fx.meta,
            VerifiedPeerCert {
                cert_der: &fx.peer_cert_der,
                attested_app_id: &wrong_id,
            },
            &registered,
        )
        .is_err());

        // Different registered k256_pubkey is rejected.
        let mut diff_k256 = registered.clone();
        diff_k256.k256_pubkey[0] ^= 0x01;
        assert!(verify_registered_kms_meta(&fx.meta, peer, &diff_k256).is_err());

        // Different registered ca_pubkey is rejected.
        let other_ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut diff_ca = registered.clone();
        diff_ca.ca_pubkey = other_ca_key.public_key_der();
        assert!(verify_registered_kms_meta(&fx.meta, peer, &diff_ca).is_err());

        // Empty ca_cert in GetMeta is rejected.
        let mut empty_ca = fx.meta.clone();
        empty_ca.ca_cert.clear();
        assert!(verify_registered_kms_meta(&empty_ca, peer, &registered).is_err());
    }
}
