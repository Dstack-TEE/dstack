// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! `DstackClientV1` against the guest-agent simulator.

use dstack_sdk::dstack_client_v0::GetKeyConfig as GetKeyConfigV0;
use dstack_sdk::dstack_client_v1::{
    DstackClientV1, GetKeyConfig, GetSecretConfig, IssueCertConfig,
};

fn client() -> DstackClientV1 {
    DstackClientV1::new(None)
}

#[tokio::test]
async fn version_answers_on_the_v1_surface() {
    let response = client().version().await.unwrap();
    assert!(!response.version.is_empty());
}

#[tokio::test]
async fn get_key_returns_a_key_public_key_and_two_link_chain() {
    for algorithm in ["secp256k1", "ed25519"] {
        let response = client()
            .get_key(
                GetKeyConfig::builder()
                    .domain("storage-encryption")
                    .algorithm(algorithm)
                    .build(),
            )
            .await
            .unwrap();

        // 32 raw bytes for both algorithms, hex-encoded on the wire.
        assert_eq!(response.key.len(), 32);
        // The chain is the key's chain and nothing else: the claim link and the
        // KMS link. v0's `Sign` prepended the payload signature to its list, so
        // the real chain there started at index 1.
        assert_eq!(response.signature_chain.len(), 2);
        assert_eq!(response.signature_chain[0].len(), 65);
    }
}

/// A key from another epoch than the one asked for must not pass as the
/// requested one. A stub agent stands in for the simulator, answering every
/// request with root epoch 1 and app epoch 2.
#[tokio::test]
async fn get_key_rejects_epochs_other_than_the_requested_ones() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        let body = format!(
            r#"{{"key":"{}","public_key":"{}","signature_chain":[],"root_epoch":1,"app_epoch":2}}"#,
            "aa".repeat(32),
            "bb".repeat(33)
        );
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read(&mut [0; 4096]);
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    let client = DstackClientV1::new(Some(&endpoint));
    for (root, app) in [(Some(0), None), (None, Some(1)), (Some(1), Some(3))] {
        let err = client
            .get_key(
                GetKeyConfig::builder()
                    .domain("d")
                    .algorithm("secp256k1")
                    .maybe_root_epoch(root)
                    .maybe_app_epoch(app)
                    .build(),
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("different epochs than requested"),
            "{err:#}"
        );
    }
    let key = client
        .get_key(
            GetKeyConfig::builder()
                .domain("d")
                .algorithm("secp256k1")
                .root_epoch(1)
                .app_epoch(2)
                .build(),
        )
        .await
        .unwrap();
    assert_eq!((key.root_epoch, key.app_epoch), (1, 2));
}

/// An agent older than the epoch fields ignores the selectors and omits them.
#[tokio::test]
async fn get_key_rejects_omitted_epochs_when_requested() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        let body = format!(
            r#"{{"key":"{}","public_key":"{}","signature_chain":[]}}"#,
            "aa".repeat(32),
            "bb".repeat(33)
        );
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read(&mut [0; 4096]);
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    let client = DstackClientV1::new(Some(&endpoint));
    for (root, app) in [(Some(0), None), (None, Some(0))] {
        let err = client
            .get_key(
                GetKeyConfig::builder()
                    .domain("d")
                    .algorithm("secp256k1")
                    .maybe_root_epoch(root)
                    .maybe_app_epoch(app)
                    .build(),
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("different epochs than requested"),
            "{err:#}"
        );
    }
    let key = client
        .get_key(
            GetKeyConfig::builder()
                .domain("d")
                .algorithm("secp256k1")
                .build(),
        )
        .await
        .unwrap();
    assert_eq!((key.root_epoch, key.app_epoch), (0, 0));
}

#[tokio::test]
async fn get_key_public_key_lengths_are_the_specified_ones() {
    let secp = client()
        .get_key(
            GetKeyConfig::builder()
                .domain("storage-encryption")
                .algorithm("secp256k1")
                .build(),
        )
        .await
        .unwrap();
    assert_eq!(secp.public_key.len(), 33, "SEC1 compressed");

    let ed = client()
        .get_key(
            GetKeyConfig::builder()
                .domain("storage-encryption")
                .algorithm("ed25519")
                .build(),
        )
        .await
        .unwrap();
    assert_eq!(ed.public_key.len(), 32);
}

/// v1 has no default algorithm and no `k256` alias, so a caller cannot ask for
/// nothing in particular and get a key.
#[tokio::test]
async fn get_key_rejects_an_empty_or_unknown_algorithm() {
    assert!(client()
        .get_key(
            GetKeyConfig::builder()
                .domain("storage-encryption")
                .algorithm("")
                .build()
        )
        .await
        .is_err());
    for algorithm in ["k256", "rsa", "secp256k1_prehashed"] {
        assert!(
            client()
                .get_key(
                    GetKeyConfig::builder()
                        .domain("storage-encryption")
                        .algorithm(algorithm)
                        .build()
                )
                .await
                .is_err(),
            "v1 accepted algorithm {algorithm:?}"
        );
    }
}

/// Derivation is flat: a domain that looks like a path is just a domain.
#[tokio::test]
async fn different_domains_yield_different_keys() {
    let a = client()
        .get_key(
            GetKeyConfig::builder()
                .domain("a")
                .algorithm("secp256k1")
                .build(),
        )
        .await
        .unwrap();
    let b = client()
        .get_key(
            GetKeyConfig::builder()
                .domain("a/b")
                .algorithm("secp256k1")
                .build(),
        )
        .await
        .unwrap();
    assert_ne!(a.key, b.key);
}

/// The two curves no longer share one secret, which is the whole reason the v1
/// KDF exists.
#[tokio::test]
async fn the_two_algorithms_never_share_key_material() {
    let secp = client()
        .get_key(
            GetKeyConfig::builder()
                .domain("storage-encryption")
                .algorithm("secp256k1")
                .build(),
        )
        .await
        .unwrap();
    let ed = client()
        .get_key(
            GetKeyConfig::builder()
                .domain("storage-encryption")
                .algorithm("ed25519")
                .build(),
        )
        .await
        .unwrap();
    assert_ne!(secp.key, ed.key);
}

/// **v1 keys are not v0 keys.** This is the migration contract, asserted rather
/// than merely documented: an app that reuses its v0 path as a v1 domain gets
/// different key material.
#[tokio::test]
// The point of the assertion is that the two surfaces disagree, so it has to
// name the deprecated one.
#[allow(deprecated)]
async fn v1_keys_differ_from_v0_keys_for_the_same_name() {
    let v1 = client()
        .get_key(
            GetKeyConfig::builder()
                .domain("test")
                .algorithm("secp256k1")
                .build(),
        )
        .await
        .unwrap();
    let v0 = dstack_sdk::dstack_client_v0::DstackClientV0::new(None)
        .get_key(
            GetKeyConfigV0::builder()
                .path("test")
                .purpose("signing")
                .build(),
        )
        .await
        .unwrap();
    assert_ne!(v1.key, hex::decode(&v0.key).unwrap());
}

/// The simulator's keys come from no KMS, so it has no app key seed and must
/// refuse a secret. 501 tells a caller to stop, where a 400 would mean "fix the
/// request".
#[tokio::test]
async fn get_secret_is_refused_without_an_app_key_seed() {
    let err = client()
        .get_secret(
            GetSecretConfig::builder()
                .domain("storage-encryption")
                .length(32)
                .build(),
        )
        .await
        .unwrap_err();
    let message = format!("{err:#}");
    assert!(message.starts_with("HTTP 501: "), "{message}");
    assert!(message.contains("key format v2"), "{message}");
}

/// The second simulator has an app key seed, the root the vectors in
/// `docs/guest-api-v1.md` were generated from, so a real agent has to answer
/// with exactly those bytes, in the encoding this client decodes.
#[tokio::test]
async fn get_secret_derives_the_committed_vectors() {
    let endpoint = std::env::var("DSTACK_SIMULATOR_V2_ENDPOINT")
        .expect("DSTACK_SIMULATOR_V2_ENDPOINT must point at the simulator with an app key seed");
    let client = DstackClientV1::new(Some(&endpoint));
    for (length, expected) in [
        (
            32,
            "2ac0df1b075d893f10ce39795cfb67230716d7721e9b1f4302a14b3b981254af",
        ),
        (16, "cd51e1aee9e86ce39634fc39757ba320"),
    ] {
        let response = client
            .get_secret(
                GetSecretConfig::builder()
                    .domain("storage-encryption")
                    .length(length)
                    .build(),
            )
            .await
            .unwrap();
        assert_eq!(hex::encode(&response.secret), expected);
        assert_eq!((response.root_epoch, response.app_epoch), (0, 0));
    }
}

#[tokio::test]
async fn get_secret_rejects_a_length_out_of_range_before_the_round_trip() {
    // No agent listens here: the check must fail first.
    let client = DstackClientV1::new(Some("http://127.0.0.1:1"));
    for length in [0, 15, 65] {
        let err = client
            .get_secret(
                GetSecretConfig::builder()
                    .domain("d")
                    .length(length)
                    .build(),
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("length must be between 16 and 64 bytes, got {length}")
        );
    }
}

/// A fake agent that answers every request with `body`, whatever was asked.
fn agent_answering(body: String) -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read(&mut [0; 4096]);
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    endpoint
}

fn secret_request(length: u32, root: Option<u32>, app: Option<u32>) -> GetSecretConfig {
    GetSecretConfig::builder()
        .domain("d")
        .length(length)
        .maybe_root_epoch(root)
        .maybe_app_epoch(app)
        .build()
}

/// A stub agent stands in for one with an app key seed: it answers every
/// request with a 32-byte secret under root epoch 1 and app epoch 2.
#[tokio::test]
async fn get_secret_checks_the_epochs_and_the_length_of_the_answer() {
    let endpoint = agent_answering(format!(
        r#"{{"secret":"{}","root_epoch":1,"app_epoch":2}}"#,
        "aa".repeat(32)
    ));
    let client = DstackClientV1::new(Some(&endpoint));
    let request = secret_request;

    let secret = client
        .get_secret(request(32, Some(1), Some(2)))
        .await
        .unwrap();
    assert_eq!(secret.secret, vec![0xaa; 32]);
    assert_eq!((secret.root_epoch, secret.app_epoch), (1, 2));

    for (root, app) in [(Some(0), None), (None, Some(1))] {
        let err = client.get_secret(request(32, root, app)).await.unwrap_err();
        assert!(
            err.to_string().contains("different epochs than requested"),
            "{err:#}"
        );
    }
    let err = client
        .get_secret(request(16, None, None))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("wrong length"), "{err:#}");

    // `Debug` names the length and never the bytes: 0xaa is 170.
    let debug = format!("{secret:?}");
    assert!(debug.contains("<32 bytes redacted>"), "{debug}");
    assert!(!debug.contains("170") && !debug.contains("aa"), "{debug}");
}

/// Both epochs are part of every `GetSecret` answer, zero included. A response
/// without one is refused even when the caller named no epoch, and the error
/// does not repeat the secret.
#[tokio::test]
async fn get_secret_needs_both_epochs_in_the_answer() {
    let secret = "ab".repeat(32);
    for (epochs, missing) in [
        ("", "root_epoch"),
        (r#","app_epoch":0"#, "root_epoch"),
        (r#","root_epoch":0"#, "app_epoch"),
        (r#","root_epoch":null,"app_epoch":0"#, "root_epoch"),
    ] {
        let endpoint = agent_answering(format!(r#"{{"secret":"{secret}"{epochs}}}"#));
        let client = DstackClientV1::new(Some(&endpoint));
        for (root, app) in [(None, None), (Some(0), Some(0))] {
            let err = client
                .get_secret(secret_request(32, root, app))
                .await
                .unwrap_err();
            let message = format!("{err:#}");
            assert!(
                message.contains(&format!("names no {missing}")),
                "{epochs}: {message}"
            );
            assert!(!message.contains(&secret), "{message}");
        }
    }
}

/// Epoch zero is a value: an answer that names it explicitly is accepted, with
/// and without a request for it.
#[tokio::test]
async fn get_secret_accepts_an_explicit_epoch_zero() {
    let endpoint = agent_answering(format!(
        r#"{{"secret":"{}","root_epoch":0,"app_epoch":0}}"#,
        "ab".repeat(32)
    ));
    let client = DstackClientV1::new(Some(&endpoint));
    for (root, app) in [(None, None), (Some(0), Some(0)), (Some(0), None)] {
        let secret = client
            .get_secret(secret_request(32, root, app))
            .await
            .unwrap();
        assert_eq!((secret.root_epoch, secret.app_epoch), (0, 0));
    }
    let err = client
        .get_secret(secret_request(32, Some(1), None))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("different epochs than requested"),
        "{err:#}"
    );
}

#[tokio::test]
async fn attest_returns_an_attestation() {
    let response = client().attest(b"test".to_vec(), false).await.unwrap();
    assert!(!response.attestation.is_empty());
    assert!(response.boottime_gpu_evidence.is_empty());
}

/// Boot-time GPU evidence comes back in the same bundle shape `attest_gpu`
/// uses, so a consumer needs one parser rather than two. Absence is the empty
/// list, not a sentinel.
#[tokio::test]
async fn attest_can_ask_for_the_boot_time_gpu_evidence() {
    // The simulator has no GPU output, so the list comes back empty. What is
    // under test is that the flag is accepted on this surface at all -- it is
    // reserved on v0 -- and that the field decodes as a bundle list.
    let response = client().attest(b"test".to_vec(), true).await.unwrap();
    assert!(!response.attestation.is_empty());

    let bundles: &Vec<dstack_sdk::dstack_client_v1::GpuEvidenceBundle> =
        &response.boottime_gpu_evidence;
    assert!(bundles.is_empty(), "the simulator has no GPU output");
    for bundle in bundles {
        assert_eq!(bundle.vendor, "nvidia");
        assert_eq!(bundle.format, dstack_sdk::dstack_client_v1::FORMAT_BOOTTIME);
        assert!(!bundle.evidence.is_empty());
    }
}

/// The two sources must stay distinguishable: a verifier for the live
/// measurement does not appraise the boot record.
#[test]
fn the_two_gpu_evidence_formats_are_distinct() {
    use dstack_sdk::dstack_client_v1::{FORMAT_BOOTTIME, FORMAT_ON_DEMAND};
    assert_eq!(FORMAT_BOOTTIME, "nvidia-nvattest-boottime-json-v1");
    assert_eq!(FORMAT_ON_DEMAND, "nvidia-nvattest-collect-evidence-json-v1");
    assert_ne!(FORMAT_BOOTTIME, FORMAT_ON_DEMAND);
}

#[tokio::test]
async fn attest_rejects_report_data_outside_1_to_64_bytes() {
    assert!(client().attest(vec![], false).await.is_err());
    assert!(client().attest(vec![0u8; 65], false).await.is_err());
}

#[tokio::test]
async fn attest_gpu_validates_the_nonce_length() {
    for len in [0usize, 16, 31, 33, 64] {
        assert!(
            client().attest_gpu(vec![0u8; len]).await.is_err(),
            "a {len}-byte nonce must be rejected"
        );
    }
    // A correctly sized nonce gets past the client and fails at the simulator,
    // which has no GPU to attest. 501, not 4xx: the request was well-formed and
    // no retry of it will ever succeed on an image that ships no nvattest.
    let err = client()
        .attest_gpu(vec![0xab; 32])
        .await
        .expect_err("the simulator has no GPU to attest");
    let err = format!("{err:#}");
    assert!(err.contains("HTTP 501"), "{err}");
    assert!(err.contains("GPU attestation is not available"), "{err}");
}

#[tokio::test]
async fn info_reports_identity_and_configuration() {
    let info = client().info().await.unwrap();

    assert!(!info.app_id.is_empty());
    assert!(!info.instance_id.is_empty());
    assert_eq!(info.compose_hash.len(), 32);
    // The app-compose document is served directly rather than nested inside a
    // `tcb_info` JSON string, which is what v0 did.
    assert!(info.app_compose.starts_with('{'));
}

#[tokio::test]
async fn issue_cert_returns_a_key_and_a_chain() {
    let response = client()
        .issue_cert(
            IssueCertConfig::builder()
                .subject("example.com")
                .usage_server_auth(true)
                .build(),
        )
        .await
        .unwrap();

    assert!(response.key.contains("BEGIN"), "expected a PEM key");
    assert!(!response.certificate_chain.is_empty());
}

/// Committed v1 key vectors, as the agent produces them from the simulator's
/// fixed app root key (`sdk/simulator/appkeys.json`).
///
/// The SDK derives nothing itself -- it is a transport mirror -- so what this
/// pins is the pair of things it can actually get wrong or notice: that the
/// client decodes the v1 wire format correctly, and that the agent's KDF has
/// not moved under it. The construction these bytes come from is specified in
/// `docs/guest-api-v1.md` and implemented once in `ra_tls::api_v1`, which
/// is the source of truth; the vectors there pin the primitive directly.
///
/// A diff here is a change to deployed key material. Fix the derivation, do not
/// update the vector.
#[tokio::test]
async fn derives_the_committed_key_vectors() {
    let vectors = [
        (
            "storage-encryption",
            "secp256k1",
            "b9fa657a9b12a35468341fe9204cad53d393b35f05184546fbc5c329a526cf79",
            "0380a54b49c2ad61341d7ade1f41df5061783f8be45911bed81a8048bed2a60b36",
        ),
        (
            "storage-encryption",
            "ed25519",
            "4330ca9a8816f4e2be49b6b1c54a619940d70263429e9efe1fa5c3e269ef2786",
            "ec766df0797ac4be0e85af6cd48cf26c834527ec0156550cbd4e68c9934748b7",
        ),
        (
            "",
            "secp256k1",
            "1405a12f0670bad157ae87f2da4f29e531bde7d05ff17a070e5191120557613a",
            "02b3634254d8ec857b5149237c7232c9c9355a3186b20d3e873029f7a161a50284",
        ),
    ];
    for (domain, algorithm, expected_key, expected_public_key) in vectors {
        let response = client()
            .get_key(
                GetKeyConfig::builder()
                    .domain(domain)
                    .algorithm(algorithm)
                    .build(),
            )
            .await
            .unwrap();
        assert_eq!(
            hex::encode(&response.key),
            expected_key,
            "v1 key vector changed for ({domain:?}, {algorithm})"
        );
        assert_eq!(
            hex::encode(&response.public_key),
            expected_public_key,
            "v1 public key vector changed for ({domain:?}, {algorithm})"
        );
    }
}

/// The private key `issue_cert` returns is not derived from the app identity:
/// two identical requests produce two unrelated keys.
#[tokio::test]
async fn issue_cert_generates_a_fresh_key_per_call() {
    let config = || IssueCertConfig::builder().subject("example.com").build();
    let first = client().issue_cert(config()).await.unwrap();
    let second = client().issue_cert(config()).await.unwrap();
    assert_ne!(first.key, second.key);
}

/// An agent that predates v1 has no `/v1` mount, so it answers with a plain
/// HTML 404 rather than a prpc error -- and that page is the only clue the
/// caller gets. The simulator's tappd socket serves no `/v1` either, so it
/// stands in for one here.
#[tokio::test]
async fn a_missing_v1_mount_is_reported_with_its_status() {
    let endpoint = std::env::var("TAPPD_SIMULATOR_ENDPOINT")
        .expect("TAPPD_SIMULATOR_ENDPOINT must point at the simulator");
    let err = DstackClientV1::new(Some(&endpoint))
        .version()
        .await
        .unwrap_err();

    let message = format!("{err:#}");
    assert!(
        message.starts_with("HTTP 404: <!DOCTYPE html>"),
        "expected the status and the server's page, got: {message}"
    );
}
