// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! Post-bootstrap attested KMS root-epoch verification for `dstackup install`.
//!
//! After the single-node KMS CVM finishes `auto_bootstrap_domain`, `dstackup`
//! queries `KMS.GetMeta` over the loopback port forward, verifies both the live
//! `kms:rpc` TLS certificate and the embedded `bootstrap_info` attestation
//! against built-in hardware roots, checks that `report_data` commits to the
//! epoch-0 `(ca_pubkey, k256_pubkey)` pair, and checks that the attested KMS
//! identity (`app_id`, `compose_hash`, and pinned `os_image_hash`) matches the
//! KMS CVM `dstackup` deployed before writing `kmsContractAddr` and
//! `rootEpochs[0]` into `auth-allowlist.json`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Context, Result};
use dstack_attest::attestation::{AttestationVerifier, DstackVerifiedReport, VersionedAttestation};
use dstack_cli_core::config::norm_hex;
use dstack_cli_core::host::Platform;
use dstack_cli_core::vmm::Vmm;
use dstack_kms_rpc::{kms_client::KmsClient, GetMetaResponse};
use ra_rpc::client::RaClientConfig;
use ra_tls::traits::CertExt;
use sha3::{Digest, Keccak256};
use x509_parser::prelude::{FromDer, SubjectPublicKeyInfo, X509Certificate};

const KMS_RPC_CERT_USAGE: &str = "kms:rpc";

/// Expected identity of the KMS CVM being bootstrapped on this host.
#[derive(Debug, Clone)]
pub(crate) struct ExpectedKms<'a> {
    pub platform: Platform,
    /// Expected 20-byte KMS app ID (hex, with or without `0x`), when known.
    pub app_id: Option<&'a str>,
    /// Expected 32-byte KMS compose hash (hex, with or without `0x`), when known.
    pub compose_hash: Option<&'a str>,
    /// Expected 32-byte OS image hash (hex, with or without `0x`), when pinned.
    pub os_image_hash: Option<&'a str>,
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
    let verifier = Arc::new(
        AttestationVerifier::new_prod(None)
            .context("initializing attestation verifier for KMS bootstrap")?,
    );
    let prpc_url = format!("{}/prpc", kms_url.trim_end_matches('/'));
    let peer_cert: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let captured = peer_cert.clone();
    let ra_client = RaClientConfig::builder()
        .remote_uri(prpc_url)
        .tls_skip_ca_verification(true)
        .tls_built_in_root_certs(false)
        .attestation_verifier(verifier.clone())
        .cert_validator(Box::new(move |info| {
            let info = info.context("missing KMS server certificate")?;
            if info.attestation.is_none() {
                bail!("KMS server certificate has no verified attestation");
            }
            let Some(usage) = info.special_usage.as_deref() else {
                bail!("KMS server certificate is missing special usage");
            };
            if usage != KMS_RPC_CERT_USAGE {
                bail!("unexpected KMS server certificate usage: {usage}");
            }
            *captured
                .lock()
                .map_err(|_| anyhow!("KMS certificate lock poisoned"))? = Some(info.cert_der);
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
                let cert_der = peer_cert
                    .lock()
                    .map_err(|_| anyhow!("KMS certificate lock poisoned"))?
                    .take()
                    .context("missing KMS TLS peer certificate")?;
                return verify_kms_bootstrap(&meta, Some(&cert_der), expected, &verifier).await;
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
                "KMS did not become ready for root-epoch registration within {}s (last error: {})",
                timeout.as_secs(),
                last_err.as_deref().unwrap_or("timeout")
            );
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Cryptographically verify a `KMS.GetMeta` response's `bootstrap_info` and
/// optional TLS peer certificate before registering `kmsContractAddr` and
/// `rootEpochs[0]`.
pub(crate) async fn verify_kms_bootstrap(
    meta: &GetMetaResponse,
    peer_cert_der: Option<&[u8]>,
    expected: &ExpectedKms<'_>,
    verifier: &AttestationVerifier,
) -> Result<VerifiedKmsBootstrap> {
    let bootstrap = meta.bootstrap_info.as_ref().context(
        "KMS GetMeta returned no bootstrap_info attestation \
         (requires KMS 0.6+ with attested bootstrap)",
    )?;
    ensure!(
        !bootstrap.ca_pubkey.is_empty(),
        "KMS bootstrap_info has empty ca_pubkey"
    );
    ensure!(
        !bootstrap.k256_pubkey.is_empty(),
        "KMS bootstrap_info has empty k256_pubkey"
    );
    ensure!(
        !bootstrap.attestation.is_empty(),
        "KMS bootstrap_info has empty attestation"
    );
    ensure!(
        bootstrap.k256_pubkey == meta.k256_pubkey,
        "KMS GetMeta k256_pubkey does not match bootstrap_info.k256_pubkey"
    );

    let (_, ca_spki) = SubjectPublicKeyInfo::from_der(&bootstrap.ca_pubkey)
        .context("KMS bootstrap_info.ca_pubkey is not valid SubjectPublicKeyInfo DER")?;

    let root_pem = if meta.ca_cert.is_empty() {
        None
    } else {
        let (_, pem) = x509_parser::pem::parse_x509_pem(meta.ca_cert.as_bytes())
            .context("invalid KMS root CA PEM in GetMeta")?;
        Some(pem)
    };
    let root_cert = match &root_pem {
        None => None,
        Some(pem) => {
            let root = pem
                .parse_x509()
                .context("invalid KMS root CA certificate in GetMeta")?;
            ensure!(root.is_ca(), "KMS GetMeta ca_cert is not a CA certificate");
            ensure!(
                root.validity().is_valid(),
                "KMS GetMeta ca_cert is expired or not yet valid"
            );
            ensure!(
                root.public_key().raw == bootstrap.ca_pubkey.as_slice(),
                "KMS GetMeta ca_cert public key does not match bootstrap_info.ca_pubkey"
            );
            Some(root)
        }
    };

    if let Some(cert_der) = peer_cert_der {
        let (_, leaf) =
            X509Certificate::from_der(cert_der).context("invalid KMS TLS peer certificate")?;
        ensure!(
            !leaf.is_ca(),
            "KMS TLS peer certificate must not be a CA certificate"
        );
        ensure!(
            leaf.validity().is_valid(),
            "KMS TLS peer certificate is expired or not yet valid"
        );
        ensure!(
            leaf.get_special_usage()
                .context("reading KMS TLS peer certificate usage")?
                .as_deref()
                == Some(KMS_RPC_CERT_USAGE),
            "KMS TLS peer certificate does not have usage `{KMS_RPC_CERT_USAGE}`"
        );
        if let Some(root) = &root_cert {
            ensure!(
                leaf.issuer() == root.subject(),
                "KMS TLS peer certificate issuer does not match root CA subject"
            );
        }
        leaf.verify_signature(Some(&ca_spki))
            .context("KMS TLS peer certificate was not signed by bootstrap_info.ca_pubkey")?;
    }

    let versioned = VersionedAttestation::from_bytes(&bootstrap.attestation)
        .context("decoding KMS bootstrap attestation")?;
    let verified = versioned
        .into_v1()
        .verify(verifier)
        .await
        .context("KMS bootstrap attestation verification failed")?;

    match expected.platform {
        Platform::Tdx => ensure!(
            matches!(
                verified.report,
                DstackVerifiedReport::DstackTdx(_) | DstackVerifiedReport::DstackGcpTdx { .. }
            ),
            "expected a TDX KMS bootstrap attestation, got {:?}",
            verified.quote.variant()
        ),
        Platform::AmdSevSnp => ensure!(
            matches!(verified.report, DstackVerifiedReport::DstackAmdSevSnp(_)),
            "expected an AMD SEV-SNP KMS bootstrap attestation, got {:?}",
            verified.quote.variant()
        ),
    }

    let expected_rd = generated_keys_report_data(&bootstrap.ca_pubkey, &bootstrap.k256_pubkey);
    ensure!(
        verified.report_data == expected_rd,
        "KMS bootstrap attestation report_data does not match bootstrap_info public keys"
    );

    let app_info = verified
        .decode_app_info(false)
        .context("decoding KMS app info from bootstrap attestation")?;
    ensure!(
        app_info.app_id.len() == 20,
        "attested KMS app_id must be 20 bytes, got {}",
        app_info.app_id.len()
    );
    ensure!(
        app_info.compose_hash.len() == 32,
        "attested KMS compose_hash must be 32 bytes, got {}",
        app_info.compose_hash.len()
    );

    let kms_app_id = hex::encode(&app_info.app_id);
    if let Some(expected_app_id) = expected.app_id {
        ensure!(
            norm_hex(&kms_app_id) == norm_hex(expected_app_id),
            "attested KMS app_id 0x{kms_app_id} does not match expected 0x{}",
            norm_hex(expected_app_id)
        );
    }

    let attested_compose_hash = hex::encode(&app_info.compose_hash);
    if let Some(expected_compose_hash) = expected.compose_hash {
        ensure!(
            norm_hex(&attested_compose_hash) == norm_hex(expected_compose_hash),
            "attested KMS compose_hash 0x{attested_compose_hash} does not match expected 0x{}",
            norm_hex(expected_compose_hash)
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
            _ => {
                ensure!(
                    !app_info.os_image_hash.is_empty(),
                    "attested KMS bootstrap evidence does not carry os_image_hash"
                );
                hex::encode(&app_info.os_image_hash)
            }
        };
        ensure!(
            norm_hex(&verified_os_image) == norm_hex(expected_os_image),
            "attested KMS os_image_hash 0x{verified_os_image} does not match pinned 0x{}",
            norm_hex(expected_os_image)
        );
    }

    Ok(VerifiedKmsBootstrap {
        kms_app_id,
        ca_pubkey: bootstrap.ca_pubkey.clone(),
        k256_pubkey: bootstrap.k256_pubkey.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use dstack_attest::attestation::{
        Attestation, AttestationQuote, AttestationVerifierConfig, CollateralUrls, RootCaPaths,
        SnpQuote,
    };
    use dstack_kms_rpc::BootstrapResponse;
    use dstack_mr::sev::{
        compute_expected_measurement, sev_os_image_measurement_from_input, MeasurementInput,
        OvmfSectionParam, SnpMeasurementDocument,
    };
    use dstack_types::mr_config::MrConfigV3;
    use dstack_types::KeyProviderKind;
    use ra_tls::cert::CertRequest;
    use ra_tls::rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
    use sha2::Sha256;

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

    #[tokio::test]
    async fn verifies_attested_sev_snp_bootstrap_and_rejects_tampering() {
        let fx = build_snp_fixture().await;
        let expected = ExpectedKms {
            platform: Platform::AmdSevSnp,
            app_id: Some(&fx.app_id),
            compose_hash: Some(&fx.compose_hash),
            os_image_hash: Some(&fx.os_image_hash),
        };
        let verified =
            verify_kms_bootstrap(&fx.meta, Some(&fx.peer_cert_der), &expected, &fx.verifier)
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
            verify_kms_bootstrap(&no_boot, Some(&fx.peer_cert_der), &expected, &fx.verifier)
                .await
                .is_err()
        );

        // Tampered k256_pubkey breaks report_data binding.
        let mut tampered_key = fx.meta.clone();
        tampered_key.k256_pubkey[0] ^= 0x01;
        tampered_key.bootstrap_info.as_mut().unwrap().k256_pubkey[0] ^= 0x01;
        let err = verify_kms_bootstrap(
            &tampered_key,
            Some(&fx.peer_cert_der),
            &expected,
            &fx.verifier,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("report_data"), "unexpected error: {err}");

        // Wrong expected app_id, compose_hash, os_image_hash, or platform are rejected.
        let wrong_app = ExpectedKms {
            app_id: Some(&"bb".repeat(20)),
            ..expected.clone()
        };
        assert!(
            verify_kms_bootstrap(&fx.meta, Some(&fx.peer_cert_der), &wrong_app, &fx.verifier)
                .await
                .is_err()
        );

        let wrong_compose = ExpectedKms {
            compose_hash: Some(&"cc".repeat(32)),
            ..expected.clone()
        };
        assert!(verify_kms_bootstrap(
            &fx.meta,
            Some(&fx.peer_cert_der),
            &wrong_compose,
            &fx.verifier
        )
        .await
        .is_err());

        let wrong_os = ExpectedKms {
            os_image_hash: Some(&"dd".repeat(32)),
            ..expected.clone()
        };
        assert!(
            verify_kms_bootstrap(&fx.meta, Some(&fx.peer_cert_der), &wrong_os, &fx.verifier)
                .await
                .is_err()
        );

        let wrong_platform = ExpectedKms {
            platform: Platform::Tdx,
            ..expected.clone()
        };
        assert!(verify_kms_bootstrap(
            &fx.meta,
            Some(&fx.peer_cert_der),
            &wrong_platform,
            &fx.verifier
        )
        .await
        .is_err());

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
        let rogue_peer = CertRequest::builder()
            .subject("10.0.2.2")
            .special_usage(KMS_RPC_CERT_USAGE)
            .key(&rogue_rpc_key)
            .build()
            .signed_by(&rogue_ca, &rogue_ca_key)
            .unwrap();
        assert!(
            verify_kms_bootstrap(&fx.meta, Some(rogue_peer.der()), &expected, &fx.verifier)
                .await
                .is_err()
        );
    }
}
