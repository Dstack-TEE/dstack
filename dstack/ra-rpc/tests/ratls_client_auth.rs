// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! End-to-end check that a Rocket server using [`RaTlsClientAuth`] authenticates
//! clients by the attestation in their certificate rather than by its issuer.
//!
//! The cases that matter:
//!   * a certificate minted from a temp CA is accepted for older guests and
//!     tokenless KMS onboarding;
//!   * a self-issued RA-TLS certificate is accepted too, which is what lets clients
//!     stop fetching CA material;
//!   * a certificate with no attestation is rejected during the handshake;
//!   * an anonymous connection still reaches the handler, so the unauthenticated
//!     RPCs stay reachable.

use anyhow::{Context, Result};
use ra_rpc::ratls_client_verifier::RaTlsClientAuth;
use ra_tls::attestation::{Attestation, AttestationQuote, TdxQuote, VersionedAttestation};
use ra_tls::cert::CertRequest;
use ra_tls::rcgen::{Certificate, KeyPair, PKCS_ECDSA_P256_SHA256};
use rocket::tls::Resolver as _;

struct CertPair {
    cert_pem: String,
    key_pem: String,
}

fn attestation() -> VersionedAttestation {
    Attestation {
        quote: AttestationQuote::DstackTdx(TdxQuote {
            quote: vec![1, 2, 3],
            event_log: vec![],
        }),
        runtime_events: vec![],
        report_data: [0u8; 64],
        config: "".into(),
        report: (),
    }
    .into_versioned()
}

fn server_cert() -> CertPair {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let alt_names = vec!["localhost".to_string()];
    let cert = CertRequest::builder()
        .subject("test server")
        .key(&key)
        .alt_names(&alt_names)
        .usage_server_auth(true)
        .build()
        .self_signed()
        .unwrap();
    CertPair {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    }
}

fn client_cert(with_attestation: bool, issuer: Option<(&Certificate, &KeyPair)>) -> CertPair {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let att = attestation();
    let req = CertRequest::builder()
        .subject("test client")
        .key(&key)
        .maybe_attestation(with_attestation.then_some(&att))
        .usage_client_auth(true)
        .build();
    let cert = match issuer {
        Some((ca_cert, ca_key)) => req.signed_by(ca_cert, ca_key).unwrap(),
        None => req.self_signed().unwrap(),
    };
    CertPair {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    }
}

fn temp_ca() -> (Certificate, KeyPair) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = CertRequest::builder()
        .subject("Dstack Client Temp CA")
        .key(&key)
        .ca_level(0)
        .build()
        .self_signed()
        .unwrap();
    (cert, key)
}

#[rocket::get("/whoami")]
fn whoami(cert: Option<rocket::mtls::Certificate<'_>>) -> String {
    match cert {
        None => "anonymous".to_string(),
        Some(c) => format!("cn={}", c.subject().common_name().unwrap_or("<none>")),
    }
}

/// Drive the server the way a real caller does: an HTTPS client that presents (or
/// withholds) a client certificate. Server-cert checking is off because the test
/// server is self-issued; the client certificate is the subject here.
async fn probe(port: u16, client: Option<&CertPair>) -> Result<String> {
    let mut builder = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(std::time::Duration::from_secs(10));
    if let Some(pair) = client {
        let identity_pem = format!("{}\n{}", pair.cert_pem, pair.key_pem);
        builder = builder.identity(reqwest::Identity::from_pem(identity_pem.as_bytes())?);
    }
    let response = builder
        .build()?
        .get(format!("https://127.0.0.1:{port}/whoami"))
        .send()
        .await
        .context("request failed")?
        .error_for_status()?;
    response.text().await.context("failed to read body")
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.local_addr().unwrap().port()
}

/// Launches a server configured like the KMS RA-TLS listeners and waits until it
/// accepts connections.
async fn launch_server() -> (
    u16,
    tokio::task::JoinHandle<Result<rocket::Rocket<rocket::Ignite>, rocket::Error>>,
) {
    launch_with(|rocket| rocket.attach(RaTlsClientAuth::fairing())).await
}

async fn launch_with(
    setup: impl FnOnce(rocket::Rocket<rocket::Build>) -> rocket::Rocket<rocket::Build>,
) -> (
    u16,
    tokio::task::JoinHandle<Result<rocket::Rocket<rocket::Ignite>, rocket::Error>>,
) {
    let server = server_cert();

    let port = free_port();
    // Note: no `[tls.mutual]` section at all — the resolver supplies the verifier.
    let figment = rocket::Config::figment()
        .merge(("port", port))
        .merge(("address", "127.0.0.1"))
        .merge(("log_level", "off"))
        .merge(("shutdown.ctrlc", false))
        .merge(("tls.certs", server.cert_pem.into_bytes()))
        .merge(("tls.key", server.key_pem.into_bytes()));
    let rocket = setup(rocket::custom(figment)).mount("/", rocket::routes![whoami]);
    let server_task = tokio::spawn(async move { rocket.launch().await });

    let mut up = false;
    for _ in 0..100 {
        assert!(!server_task.is_finished(), "rocket exited during launch");
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            up = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(up, "server never came up on port {port}");
    (port, server_task)
}

#[tokio::test(flavor = "multi_thread")]
async fn client_certs_are_authenticated_by_attestation_not_issuer() {
    let (port, server_task) = launch_server().await;

    // Current guests present self-issued RA-TLS certificates.
    let self_signed = client_cert(true, None);
    assert_eq!(
        probe(port, Some(&self_signed)).await.unwrap(),
        "cn=test client"
    );

    // Older guests and tokenless KMS onboarding retain temp-CA compatibility.
    let (ca_cert, ca_key) = temp_ca();
    let ca_signed = client_cert(true, Some((&ca_cert, &ca_key)));
    assert_eq!(
        probe(port, Some(&ca_signed)).await.unwrap(),
        "cn=test client"
    );

    // A cert with no attestation is refused during the handshake.
    let no_attestation = client_cert(false, None);
    let err = probe(port, Some(&no_attestation))
        .await
        .expect_err("cert without attestation must be rejected");
    let err_text = format!("{err:#}");
    // rustls usually surfaces HandshakeFailure. Under aws-lc-rs 1.18 the server
    // may close the TCP connection instead, and reqwest then reports Canceled.
    assert!(
        err_text.contains("HandshakeFailure")
            || err_text.contains("Canceled")
            || err_text.contains("connection was not ready"),
        "expected the handshake to be refused, got: {err_text}"
    );

    // Anonymous connections still work, so unauthenticated RPCs stay reachable.
    assert_eq!(probe(port, None).await.unwrap(), "anonymous");

    server_task.abort();
}

/// A `tls` section that exists but does not parse must stop the launch. Degrading to
/// "no resolver" would leave rocket serving a listener that never asks for a client
/// certificate, so every attested RPC would fail somewhere far from the cause.
#[tokio::test]
async fn a_half_written_tls_section_fails_init() {
    let figment = rocket::Config::figment().merge(("tls.certs", "/nonexistent.pem"));
    let rocket = rocket::custom(figment);
    let err = RaTlsClientAuth::init(&rocket)
        .await
        .err()
        .expect("a tls section without a key must not be ignored");
    assert!(
        format!("{err}").contains("key"),
        "expected the missing key to be named, got: {err}"
    );
}

/// No `tls` section at all is the plain-HTTP dev case: init must succeed and stay
/// inactive rather than fail the launch. (`resolve` is unreachable here - rocket only
/// calls it once a handshake is in flight, and there is no TLS listener to have one.)
#[tokio::test]
async fn no_tls_section_still_launches() {
    let rocket = rocket::custom(rocket::Config::figment());
    RaTlsClientAuth::init(&rocket)
        .await
        .expect("a plain-HTTP server must still launch");
}

/// Inline PEM bytes are what rocket's own listener accepts alongside paths. The
/// resolver reads through rocket's readers, so both shapes work.
#[tokio::test]
async fn inline_pem_bytes_are_accepted() {
    let server = server_cert();
    let figment = rocket::Config::figment()
        .merge(("tls.certs", server.cert_pem.as_bytes().to_vec()))
        .merge(("tls.key", server.key_pem.as_bytes().to_vec()));
    let rocket = rocket::custom(figment);
    RaTlsClientAuth::init(&rocket)
        .await
        .expect("inline PEM must be accepted, as it is by the stock listener");
}

/// Accepts any server certificate: the test checks key exchange, not server identity.
#[derive(Debug)]
struct AcceptAnyServerCert(std::sync::Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

async fn negotiated_group(
    port: u16,
    provider: std::sync::Arc<rustls::crypto::CryptoProvider>,
) -> rustls::NamedGroup {
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(AcceptAnyServerCert(provider)))
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    tls.get_ref()
        .1
        .negotiated_key_exchange_group()
        .unwrap()
        .name()
}

/// Peers that support ML-KEM get a hybrid post-quantum key exchange; classical-only
/// peers still connect.
#[tokio::test(flavor = "multi_thread")]
async fn key_exchange_is_hybrid_post_quantum() {
    let (port, server_task) = launch_server().await;
    assert_eq!(
        negotiated_group(port, rustls::crypto::aws_lc_rs::default_provider().into()).await,
        rustls::NamedGroup::X25519MLKEM768
    );
    #[allow(deprecated)]
    let ring = rustls::crypto::CryptoProvider {
        kx_groups: vec![rustls::crypto::ring::kx_group::X25519],
        ..rustls::crypto::ring::default_provider()
    };
    assert_eq!(
        negotiated_group(port, ring.into()).await,
        rustls::NamedGroup::X25519
    );
    server_task.abort();
}

/// KMS and the gateway install the process default with `install_crypto_provider`,
/// so stock Rocket TLS listeners and any client built from the default (as the
/// gateway's peer-sync client is) negotiate the hybrid group too.
#[tokio::test(flavor = "multi_thread")]
async fn the_process_default_provider_negotiates_hybrid_post_quantum() {
    ra_rpc::install_crypto_provider();
    let (port, server_task) = launch_with(|rocket| rocket).await;
    let default = rustls::crypto::CryptoProvider::get_default()
        .unwrap()
        .clone();
    assert_eq!(
        negotiated_group(port, default).await,
        rustls::NamedGroup::X25519MLKEM768
    );
    server_task.abort();
}
