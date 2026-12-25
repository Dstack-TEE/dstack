// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! One-shot runs that fail, next to the result file of an earlier run that
//! passed.

use std::process::{Command, Output};

use dstack_verifier::VerificationRequest;
use ra_tls::{
    attestation::{Attestation, AttestationQuote, QuoteContentType, VersionedAttestation},
    cert::CertRequest,
};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
use serde_json::Value;

/// The option of a mode and its result file, for an input file `input`.
const CERTIFICATE: (&str, &str) = ("--verify-cert", "input.ratls-verification.json");
const REQUEST: (&str, &str) = ("--verify", "input.verification.json");

/// Runs the verifier in a directory with these files, and returns its output
/// and what the result file holds afterwards.
fn run((option, result): (&str, &str), files: &[(&str, &str)]) -> (Output, Option<Value>) {
    let directory = tempfile::tempdir().unwrap();
    let path = |name: &str| directory.path().join(name);
    std::fs::write(path(result), r#"{"is_valid":true}"#).unwrap();
    for (name, content) in files {
        std::fs::write(path(name), content).unwrap();
    }
    let output = Command::new(env!("CARGO_BIN_EXE_dstack-verifier"))
        .current_dir(&directory)
        .args([option, "input"])
        .output()
        .unwrap();
    let written = std::fs::read_to_string(path(result)).ok();
    let written = written.map(|json| serde_json::from_str(&json).unwrap());
    (output, written)
}

/// A self-signed certificate, with this attestation bound to its key.
fn certificate(attestation: Option<Attestation>) -> String {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let attestation = attestation.map(|mut attestation| {
        attestation.report_data = QuoteContentType::RaTlsCert.to_report_data(&key.public_key_der());
        attestation.into_versioned()
    });
    CertRequest::builder()
        .key(&key)
        .subject("endpoint.example.test")
        .alt_names(&["endpoint.example.test".to_string()])
        .usage_server_auth(true)
        .maybe_attestation(attestation.as_ref())
        .build()
        .self_signed()
        .unwrap()
        .pem()
}

#[test]
fn a_failed_certificate_check_replaces_an_earlier_result() {
    let no_attestation = certificate(None);
    let not_self_signed = include_str!("../fixtures/tdx-lite-v0-get-tls-key.pem");
    for (certificate, reason) in [
        ("", "failed to parse X.509 certificate"),
        ("-----BEGIN", "failed to parse PEM certificate"),
        (not_self_signed, "self-signature verification failed"),
        (&no_attestation, "RA-TLS attestation extension missing"),
    ] {
        let (output, written) = run(CERTIFICATE, &[("input", certificate)]);
        let written = written.expect(reason);
        assert_eq!(written["is_valid"], false, "{reason}: {written}");
        assert!(
            written["reason"].as_str().unwrap().contains(reason),
            "{reason}: {written}"
        );
        let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(printed, written);
        assert_eq!(output.status.code(), Some(1));
    }
}

#[test]
fn a_run_that_checks_nothing_leaves_no_earlier_result() {
    let bad_config = ("dstack-verifier.toml", "port = 0");
    for (mode, files) in [
        (REQUEST, &[("input", "{")][..]),
        (REQUEST, &[("input", r#"{"attestation":"ff"}"#)]),
        (REQUEST, &[]),
        (REQUEST, &[("input", "{}"), bad_config]),
        (CERTIFICATE, &[]),
        (CERTIFICATE, &[("input", ""), bad_config]),
    ] {
        let (output, written) = run(mode, files);
        assert_eq!(written, None, "{mode:?} {files:?}");
        assert_eq!(output.status.code(), Some(1));
    }
}

#[test]
fn a_certificate_that_could_not_be_checked_gets_no_result() {
    let request: VerificationRequest =
        serde_json::from_str(include_str!("../fixtures/sev-snp-attestation.json")).unwrap();
    let mut attestation = VersionedAttestation::from_bytes(&request.attestation.unwrap())
        .unwrap()
        .into_v1()
        .try_into_legacy()
        .unwrap();
    let AttestationQuote::DstackAmdSevSnp(quote) = &mut attestation.quote else {
        panic!("SNP fixture")
    };
    // Without them the verifier has to ask AMD KDS for the certificates.
    quote.cert_chain.clear();
    let certificate = certificate(Some(attestation));

    let unreachable_kds = r#"attestation.urls.amd_kds = "http://127.0.0.1:9""#;
    let missing_root = r#"
        [attestation]
        insecure_allow_external_trust_anchors = true
        root_ca.tdx = "missing.pem"
    "#;
    for config in [unreachable_kds, missing_root] {
        let files = [("input", &*certificate), ("dstack-verifier.toml", config)];
        let (output, written) = run(CERTIFICATE, &files);
        assert_eq!(written, None, "{config}");
        assert_eq!(output.status.code(), Some(1));
    }
}

#[test]
fn the_certificate_result_is_printed_even_if_it_cannot_be_written() {
    // The input is empty, and no file can be created in /dev/fd.
    let output = Command::new(env!("CARGO_BIN_EXE_dstack-verifier"))
        .args(["--verify-cert", "/dev/fd/0"])
        .output()
        .unwrap();
    let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(printed["is_valid"], false);
    assert_eq!(output.status.code(), Some(1));
}
