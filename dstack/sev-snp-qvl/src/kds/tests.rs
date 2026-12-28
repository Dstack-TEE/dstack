// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

async fn mock_kds(
    responses: Vec<(&'static str, &'static [u8])>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        for (status, body) in responses {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut headers = Vec::new();
            let mut buffer = [0; 1024];
            while !headers.windows(4).any(|window| window == b"\r\n\r\n") {
                let count = stream.read(&mut buffer).await.unwrap();
                assert!(count > 0);
                headers.extend_from_slice(&buffer[..count]);
            }
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
        }
    });
    (url, task)
}

/// The client checks that an answer is a certificate, and for a VCEK that the
/// ASK signed it. AMD's ARK and ASK stand in for the ASK and the VCEK.
async fn fetch_vcek(client: &AmdKdsClient) -> Result<CertBytes> {
    let ask = CertBytes {
        bytes: builtin::milan::ARK.to_vec(),
        encoding: CertEncoding::Pem,
    };
    client
        .fetch_vcek(
            AmdSnpProduct::Milan,
            &ask,
            &[7; 64],
            AmdSnpTcbVersion::default(),
        )
        .await
}

fn certificate() -> &'static [u8] {
    let ask = CertBytes {
        bytes: builtin::milan::ASK.to_vec(),
        encoding: CertEncoding::Pem,
    };
    certificate_der(&ask).unwrap().leak()
}

#[tokio::test]
async fn concurrent_vcek_misses_share_one_request_and_cache() {
    let (url, server) = mock_kds(vec![("200 OK", certificate())]).await;
    let client = AmdKdsClient::with_base_url(url).unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(64));
    let mut tasks = Vec::new();
    for _ in 0..64 {
        let client = client.clone();
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            fetch_vcek(&client).await.unwrap()
        }));
    }
    for task in tasks {
        assert_eq!(task.await.unwrap().bytes, certificate());
    }
    server.await.unwrap();
    // The listener is now closed: another request could not succeed.
    assert_eq!(fetch_vcek(&client).await.unwrap().bytes, certificate());
}

#[tokio::test]
async fn rate_limit_is_typed_and_not_cached_as_invalid_or_success() {
    let (url, server) = mock_kds(vec![
        ("429 Too Many Requests", b"limited"),
        ("200 OK", certificate()),
    ])
    .await;
    let client = AmdKdsClient::with_base_url(url).unwrap();
    let error = fetch_vcek(&client).await.unwrap_err();
    assert!(collateral_unavailable(&error), "{error:#}");
    assert!(error.chain().any(|cause| cause
        .downcast_ref::<reqwest::Error>()
        .is_some_and(|error| error.status() == Some(reqwest::StatusCode::TOO_MANY_REQUESTS))));
    assert_eq!(fetch_vcek(&client).await.unwrap().bytes, certificate());
    server.await.unwrap();
}

#[tokio::test]
async fn an_unusable_vcek_is_unavailable_collateral_and_is_refetched() {
    let of_another_ask = rcgen::generate_simple_self_signed(Vec::<String>::new())
        .unwrap()
        .cert;
    let (url, server) = mock_kds(vec![
        ("200 OK", b"<html>maintenance</html>"),
        ("200 OK", of_another_ask.der().to_vec().leak()),
        ("200 OK", certificate()),
    ])
    .await;
    let client = AmdKdsClient::with_base_url(url).unwrap();
    for _ in 0..2 {
        let error = fetch_vcek(&client).await.unwrap_err();
        assert!(collateral_unavailable(&error), "{error:#}");
    }
    assert_eq!(fetch_vcek(&client).await.unwrap().bytes, certificate());
    server.await.unwrap();
}

#[tokio::test]
async fn an_unusable_cert_chain_is_unavailable_collateral_and_is_refetched() {
    let framing = "-----BEGIN CERTIFICATE-----\nASK\n-----END CERTIFICATE-----\n".repeat(2);
    let chain = [builtin::milan::ASK, builtin::milan::ARK].concat();
    let (url, server) = mock_kds(vec![
        ("200 OK", b"<html>maintenance</html>"),
        ("200 OK", framing.into_bytes().leak()),
        ("200 OK", chain.leak()),
    ])
    .await;
    let client = AmdKdsClient::with_base_url(url).unwrap();
    for _ in 0..2 {
        let error = client
            .fetch_ca_chain(AmdSnpProduct::Milan)
            .await
            .unwrap_err();
        assert!(collateral_unavailable(&error), "{error:#}");
    }
    client.fetch_ca_chain(AmdSnpProduct::Milan).await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn a_malformed_certificate_in_the_quote_is_not_a_dependency_outage() {
    // Nothing listens here: a request would fail as unavailable collateral.
    let client = AmdKdsClient::with_base_url("http://127.0.0.1:1").unwrap();
    // A version 3 report from a Milan CPU, all zero otherwise.
    let mut report = [0; 1184];
    (report[0], report[0x188], report[0x189]) = (3, 0x19, 0x01);
    let malformed = b"not a certificate";
    for (ask, expected) in [
        (&malformed[..], "failed to parse amd ask certificate"),
        (builtin::milan::ASK, "failed to parse amd vcek certificate"),
    ] {
        let cert_chain = [ask.to_vec(), malformed.to_vec()];
        let error = QuoteVerifier::new_prod()
            .fetch_and_verify(&client, &report, &cert_chain, &[0; 64])
            .await
            .unwrap_err();
        assert!(!collateral_unavailable(&error), "{error:#}");
        assert!(format!("{error:#}").contains(expected), "{error:#}");
    }
}

#[tokio::test]
async fn an_unusable_crl_is_unavailable_collateral_and_is_refetched() {
    // Two error pages served as 200: the second is only requested if the
    // first was not kept in the cache.
    let (url, server) = mock_kds(vec![
        ("200 OK", b"<html>maintenance</html>"),
        ("200 OK", b"<html>maintenance</html>"),
    ])
    .await;
    let client = AmdKdsClient::with_base_url(url).unwrap();
    let verifier = QuoteVerifier::new_prod();
    let ask = CertBytes {
        bytes: builtin::milan::ASK.to_vec(),
        encoding: CertEncoding::Pem,
    };
    for _ in 0..2 {
        let err = verifier
            .check_ask_not_revoked(&client, AmdSnpProduct::Milan, &ask)
            .await
            .unwrap_err();
        assert!(collateral_unavailable(&err), "{err:#}");
    }
    server.await.unwrap();
}

#[tokio::test]
async fn a_new_ask_is_fetched_after_the_ttl_and_only_then_a_new_vcek() {
    const TTL: Duration = Duration::from_millis(10);
    let [old, new] = [(); 2].map(|()| {
        let key = || rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let params = || rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        let (ask_key, vcek_key) = (key(), key());
        let ask = params().self_signed(&ask_key).unwrap();
        let vcek = params().signed_by(&vcek_key, &ask, &ask_key).unwrap();
        let chain: &[u8] = ask.pem().repeat(2).into_bytes().leak();
        let vcek: &[u8] = vcek.der().to_vec().leak();
        (("200 OK", chain), ("200 OK", vcek))
    });
    let (url, server) = mock_kds(vec![old.0, old.1, old.0, new.0, new.1]).await;
    let client = AmdKdsClient::with_cache_ttl(&url, TTL).unwrap();
    let report = AttestationReport::default();
    let mut fetched = Vec::new();
    for _ in 0..3 {
        let collateral = client
            .fetch_collateral_for_product(AmdSnpProduct::Milan, &report)
            .await
            .unwrap();
        fetched.push(collateral);
        tokio::time::sleep(2 * TTL).await;
    }
    assert!(fetched[1] == fetched[0], "AMD still serves the same ASK");
    assert!(
        fetched[2].ask != fetched[0].ask,
        "the ASK is still the old one"
    );
    assert!(
        fetched[2].vcek != fetched[0].vcek,
        "the VCEK is still the old one"
    );
    server.await.unwrap();
}

/// `fetch_and_verify` takes the KDS branch whenever `cert_chain` is empty,
/// and that branch reached `AttestationReport::from_bytes` with whatever
/// the requester sent. `from_bytes` reads `bytes[0..4]` and, for an unknown
/// version, `bytes[392]`, unguarded — so an empty report is an abort, not a
/// rejected request. Both shapes come straight out of a `POST /verify`
/// body.
#[test]
fn a_short_report_without_a_cert_chain_is_rejected_rather_than_parsed() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("failed to build a test runtime");
    let verifier = QuoteVerifier::new_prod();
    let kds = AmdKdsClient::new().expect("failed to build a KDS client");

    // Empty: `&bytes[0..4]` is out of range.
    // Four bytes of version 3: `bytes[392]` is out of range.
    for report in [vec![], vec![0x03, 0x00, 0x00, 0x00], vec![0u8; 1183]] {
        let err = runtime
            .block_on(verifier.fetch_and_verify(&kds, &report, &[], &[0u8; 64]))
            .expect_err("a short report must be rejected");
        assert!(
            err.to_string()
                .contains("invalid amd sev-snp report length"),
            "unexpected error for a {}-byte report: {err:#}",
            report.len()
        );
    }
}

#[tokio::test]
async fn a_masked_chip_id_without_a_cert_chain_is_named_before_anything_is_fetched() {
    let (url, server) = mock_kds(vec![]).await;
    // The listener is closed: a request would fail as unavailable collateral.
    server.await.unwrap();
    let client = AmdKdsClient::with_base_url(url).unwrap();
    // A version 3 report from a Milan CPU, all zero otherwise.
    let mut report = [0; 1184];
    (report[0], report[0x188], report[0x189]) = (3, 0x19, 0x01);
    let err = QuoteVerifier::new_prod()
        .fetch_and_verify(&client, &report, &[], &[0; 64])
        .await
        .unwrap_err();
    assert!(!collateral_unavailable(&err), "{err:#}");
    assert!(err.to_string().contains("masks CHIP_ID"), "{err:#}");
}

#[test]
fn amd_kds_vcek_url_binds_chip_id_and_reported_tcb() {
    let chip_id = [0xab; 64];
    let tcb = AmdSnpTcbVersion {
        fmc: None,
        bootloader: 1,
        tee: 2,
        snp: 3,
        microcode: 4,
    };

    let url = amd_kds_vcek_url_with_base(
        AMD_KDS_DEFAULT_BASE_URL,
        AmdSnpProduct::Genoa,
        &chip_id,
        tcb,
    )
    .unwrap();

    assert_eq!(
        url,
        format!(
            "https://kdsintf.amd.com/vcek/v1/Genoa/{}?blSPL=1&teeSPL=2&snpSPL=3&ucodeSPL=4",
            hex::encode(chip_id)
        )
    );
}

#[test]
fn amd_kds_vcek_url_for_turin_uses_short_chip_id_and_fmc() {
    let chip_id = [0xab; 64];
    let tcb = AmdSnpTcbVersion {
        fmc: Some(5),
        bootloader: 1,
        tee: 2,
        snp: 3,
        microcode: 4,
    };

    let url = amd_kds_vcek_url_with_base(
        AMD_KDS_DEFAULT_BASE_URL,
        AmdSnpProduct::Turin,
        &chip_id,
        tcb,
    )
    .unwrap();

    assert_eq!(
        url,
        "https://kdsintf.amd.com/vcek/v1/Turin/abababababababab?fmcSPL=5&blSPL=1&teeSPL=2&snpSPL=3&ucodeSPL=4"
    );
}

#[test]
fn amd_kds_endpoint_joins_base_url_and_relative_path() {
    assert_eq!(
        join_amd_kds_url("https://mirror.example.com/vcek/v1/", "/Genoa/cert_chain"),
        "https://mirror.example.com/vcek/v1/Genoa/cert_chain"
    );
}

#[test]
fn amd_kds_cert_chain_extracts_ask_pem_and_ark_pem() {
    let chain = b"-----BEGIN CERTIFICATE-----\nASK\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nARK\n-----END CERTIFICATE-----\n";

    let (ark_cert, ask_cert) = extract_ark_ask_from_amd_kds_cert_chain(chain).unwrap();

    assert_eq!(
        ask_cert.bytes,
        b"-----BEGIN CERTIFICATE-----\nASK\n-----END CERTIFICATE-----\n".to_vec()
    );
    assert_eq!(ask_cert.encoding, CertEncoding::Pem);
    assert_eq!(
        ark_cert.bytes,
        b"-----BEGIN CERTIFICATE-----\nARK\n-----END CERTIFICATE-----\n".to_vec()
    );
    assert_eq!(ark_cert.encoding, CertEncoding::Pem);
}
