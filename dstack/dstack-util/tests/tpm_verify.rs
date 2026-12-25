// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use std::process::Command;

use dstack_types::Platform;
use ra_tls::rcgen::generate_simple_self_signed;
use tpm_attest::{PcrValue, TpmQuote};

/// Runs `dstack-util tpm-verify` on an unsigned quote over PCRs 0 to 2, all of
/// them zero, and returns what it prints.
fn tpm_verify(pcr_digest: [u8; 32]) -> String {
    // The certificate names no issuer and no CRL, so nothing is downloaded.
    let cert = generate_simple_self_signed(["ak".to_string()])
        .unwrap()
        .cert;
    let mut message = include_bytes!("../../tpm-attest/tests/tpm_quote_sample.bin").to_vec();
    let digest_start = message.len() - pcr_digest.len();
    message[digest_start..].copy_from_slice(&pcr_digest);
    let quote = TpmQuote {
        message,
        signature: Vec::new(),
        pcr_values: (0..3)
            .map(|index| PcrValue {
                index,
                algorithm: "sha256".into(),
                value: vec![0; 32],
            })
            .collect(),
        ak_cert: cert.der().to_vec(),
        platform: Platform::Gcp,
        event_log: Vec::new(),
    };

    let dir = tempfile::tempdir().unwrap();
    let root_ca = dir.path().join("root.pem");
    let quote_file = dir.path().join("quote.json");
    fs_err::write(&root_ca, cert.pem()).unwrap();
    fs_err::write(&quote_file, serde_json::to_vec(&quote).unwrap()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_dstack-util"))
        .arg("tpm-verify")
        .arg("--root-ca")
        .arg(&root_ca)
        .arg("--quote")
        .arg(&quote_file)
        .output()
        .unwrap();
    assert!(!output.status.success());
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn tpm_verify_does_not_report_a_check_that_did_not_run_as_failed() {
    // The PCR values are checked first.
    let report = tpm_verify([0xff; 32]);
    assert!(report.contains("Error: PCR digest mismatch"), "{report}");
    assert!(!report.contains("FAILED"), "{report}");

    // The signature comes next, the AK certificate chain last.
    let report = tpm_verify(ez_hash::sha256([0u8; 96]));
    assert!(report.contains("PCR Values: ✓ VERIFIED"), "{report}");
    assert!(report.contains("signature too short"), "{report}");
    assert!(!report.contains("FAILED"), "{report}");
}
