// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! Integration test: verify a real AMD SEV-SNP attestation end-to-end, offline.
//!
//! The fixtures were captured from a live dstack SEV-SNP CVM (see
//! `sev_snp_fixture.README.md`). Verification is fully offline: the VCEK and ASK
//! are bundled so the test never reaches AMD KDS, and the AMD root (ARK) is the
//! one built into `sev-snp-qvl`.

use dstack_attest::attestation::{AttestationQuote, VersionedAttestation};
use dstack_mr::sev::{sev_os_image_measurement_from_input, verify_sev_launch, MeasurementInput};
use dstack_types::{mr_config::MrConfigV3, KeyProviderKind};
use sev_snp_qvl::{
    verify_amd_snp_attestation, AmdSnpAttestationInput, QuoteVerifier, VerifiedAmdSnpReport,
};
use sha2::{Digest, Sha256};

/// Real SEV-SNP attestation captured from a dstack CVM (VersionedAttestation, SCALE V0).
const SEV_ATTESTATION_BIN: &[u8] = include_bytes!("sev_snp_attestation.bin");
/// AMD SEV intermediate (ASK / CN=SEV-Milan) for the chip that produced the report.
const SEV_ASK_PEM: &[u8] = include_bytes!("sev_snp_ask.pem");
/// Per-chip VCEK (CN=SEV-VCEK) for the report's chip_id + reported TCB.
const SEV_VCEK_PEM: &[u8] = include_bytes!("sev_snp_vcek.pem");

/// Real SEV-SNP version 5 attestation captured on an AMD EPYC Turin (fw 1.58) host.
const SEV_TURIN_V5_ATTESTATION_BIN: &[u8] = include_bytes!("sev_snp_turin_v5_attestation.bin");
/// AMD SEV intermediate (ASK / CN=SEV-Turin) for the Turin chip that signed the v5 report.
const SEV_TURIN_V5_ASK_PEM: &[u8] = include_bytes!("sev_snp_turin_v5_ask.pem");
/// Per-chip VCEK (CN=SEV-VCEK) for the Turin v5 report's chip_id + reported TCB.
const SEV_TURIN_V5_VCEK_PEM: &[u8] = include_bytes!("sev_snp_turin_v5_vcek.pem");

/// report_data marker passed to `dstack-util quote-report` when capturing the fixture.
const REPORT_DATA_MARKER: &[u8] = b"attest-test-fixture-2026";

fn expected_report_data() -> [u8; 64] {
    let mut rd = [0u8; 64];
    rd[..REPORT_DATA_MARKER.len()].copy_from_slice(REPORT_DATA_MARKER);
    rd
}

#[test]
fn verify_sev_snp_attestation_bin() {
    // Decode the VersionedAttestation captured from the CVM.
    let versioned =
        VersionedAttestation::from_scale(SEV_ATTESTATION_BIN).expect("decode VersionedAttestation");
    let VersionedAttestation::V0 { attestation } = versioned else {
        panic!("expected V0 attestation");
    };

    // The outer report_data carries our capture marker.
    assert_eq!(
        attestation.report_data,
        expected_report_data(),
        "outer attestation report_data marker"
    );

    let AttestationQuote::DstackAmdSevSnp(quote) = &attestation.quote else {
        panic!("expected an AMD SEV-SNP quote");
    };
    assert_eq!(quote.report.len(), 1184, "raw SNP report length");
    assert!(
        !quote.mr_config.is_empty(),
        "SEV-SNP quote must carry the mr_config document"
    );

    // Offline hardware verification: ARK (builtin) -> ASK -> VCEK -> report signature.
    let verified = verify_amd_snp_attestation(&AmdSnpAttestationInput {
        report: &quote.report,
        ask_pem: SEV_ASK_PEM,
        vcek_pem: SEV_VCEK_PEM,
    })
    .expect("verify SEV-SNP attestation offline");

    // The signed report_data matches the marker we requested.
    assert_eq!(
        verified.report_data,
        expected_report_data(),
        "signed report_data marker"
    );
    // A real launch measurement is present.
    assert_ne!(verified.measurement, [0u8; 48], "measurement must be set");
    // HOST_DATA binds the mr_config document; it must be non-zero for a dstack CVM.
    assert_ne!(verified.host_data, [0u8; 32], "host_data must be set");

    println!("measurement: {}", hex::encode(verified.measurement));
    println!("host_data:   {}", hex::encode(verified.host_data));
    println!("chip_id:     {}", hex::encode(verified.chip_id));
    println!("tcb_status:  {}", verified.tcb_status);

    // End-to-end OS image binding, fully offline — exactly what dstack-verifier
    // does after the hardware report verifies. Recompute the launch measurement
    // from the self-contained `sev_snp_measurement` document embedded in the
    // attestation config, require it to equal the hardware MEASUREMENT, require
    // HOST_DATA to bind the MrConfigV3 document, and verify the unified
    // os_image_hash against sha256sum.txt + measurement.snp.cbor.
    let config = upgrade_snp_config_for_split_measurement(&attestation.config);
    let binding =
        dstack_mr::sev::verify_sev_launch(&verified.measurement, &verified.host_data, &config)
            .expect("recompute SEV launch + verify os_image_hash from the attestation config");

    // The os_image_hash matches the value advertised in the CVM config.
    let config_value: serde_json::Value = serde_json::from_str(&config).expect("config json");
    assert_eq!(
        hex::encode(&binding.os_image_hash),
        config_value["os_image_hash"]
            .as_str()
            .expect("os_image_hash"),
        "verified os_image_hash"
    );
    // The HOST_DATA-bound app identity is recovered from the mr_config document.
    assert_eq!(
        hex::encode(binding.mr_config.app_id.as_deref().unwrap_or_default()),
        "86e59625be93207bc2351c4d1bba20037cec8e16",
        "mr_config app_id bound by HOST_DATA"
    );
    println!("os_image_hash: {}", hex::encode(&binding.os_image_hash));
}

// ---------------------------------------------------------------------------
// Forged / tampered quote coverage (all offline, using the real fixture).
// ---------------------------------------------------------------------------

fn decoded_attestation() -> dstack_attest::attestation::Attestation {
    let versioned =
        VersionedAttestation::from_scale(SEV_ATTESTATION_BIN).expect("decode VersionedAttestation");
    let VersionedAttestation::V0 { attestation } = versioned else {
        panic!("expected V0 attestation");
    };
    attestation
}

fn fixture_report() -> Vec<u8> {
    let attestation = decoded_attestation();
    let AttestationQuote::DstackAmdSevSnp(quote) = &attestation.quote else {
        panic!("expected an AMD SEV-SNP quote");
    };
    quote.report.clone()
}

#[test]
fn verify_sev_snp_with_supplied_crl() {
    let verifier = QuoteVerifier::new_prod();
    let report = fixture_report();
    let chain = [SEV_ASK_PEM.to_vec(), SEV_VCEK_PEM.to_vec()];
    let crl = include_bytes!("../../sev-snp-qvl/testdata/amd-milan.crl");
    let verify =
        |now| verifier.verify_with_collateral(&report, &chain, crl, &expected_report_data(), now);

    verify(1_794_000_000).expect("current Milan CRL");
    let err = verify(1_797_000_000).expect_err("expired Milan CRL");
    assert!(sev_snp_qvl::collateral_unavailable(&err), "{err:#}");
    assert!(format!("{err:#}").contains("not current"), "{err:#}");
}

fn upgrade_snp_config_for_split_measurement(config: &str) -> String {
    let mut value: serde_json::Value = serde_json::from_str(config).expect("config json");
    let measurement_doc = value["sev_snp_measurement"]
        .as_str()
        .expect("sev_snp_measurement string")
        .to_string();
    let measurement_value: serde_json::Value =
        serde_json::from_str(&measurement_doc).expect("measurement json");
    if measurement_value.get("measurement").is_some()
        && measurement_value.get("checksum_file").is_some()
    {
        return config.to_string();
    }

    let input: MeasurementInput =
        serde_json::from_value(measurement_value).expect("legacy SNP measurement input");
    let measurement = sev_os_image_measurement_from_input(&input)
        .expect("image measurement")
        .to_cbor_vec();
    let sha256sum = format!(
        "{}  {}\n",
        hex::encode(Sha256::digest(&measurement)),
        dstack_types::SNP_MEASUREMENT_FILENAME
    )
    .into_bytes();
    let document = dstack_mr::sev::SnpMeasurementDocument {
        checksum_file: sha256sum,
        measurement,
        vcpus: input.vcpus,
        vcpu_type: input.vcpu_type,
        guest_features: input.guest_features,
    };
    value["os_image_hash"] = serde_json::Value::String(hex::encode(
        dstack_types::image_hash_from_sha256sum(&document.checksum_file),
    ));
    value["sev_snp_measurement"] =
        serde_json::Value::String(serde_json::to_string(&document).expect("serialize document"));
    value.to_string()
}

fn fixture_config() -> String {
    upgrade_snp_config_for_split_measurement(&decoded_attestation().config)
}

fn verified_fixture_report() -> VerifiedAmdSnpReport {
    let report = fixture_report();
    verify_amd_snp_attestation(&AmdSnpAttestationInput {
        report: &report,
        ask_pem: SEV_ASK_PEM,
        vcek_pem: SEV_VCEK_PEM,
    })
    .expect("verify SEV-SNP attestation offline")
}

/// Rewrite the image CBOR inside the embedded `sev_snp_measurement` document.
fn with_image_measurement(
    config: &str,
    f: impl FnOnce(&mut dstack_types::SevOsImageMeasurement),
) -> String {
    let mut value: serde_json::Value = serde_json::from_str(config).expect("config json");
    let measurement_doc = value["sev_snp_measurement"]
        .as_str()
        .expect("sev_snp_measurement string")
        .to_string();
    let mut document: dstack_mr::sev::SnpMeasurementDocument =
        serde_json::from_str(&measurement_doc).expect("measurement json");
    let mut image = dstack_types::SevOsImageMeasurement::from_cbor_slice(&document.measurement)
        .expect("decode measurement.snp.cbor");
    f(&mut image);
    document.measurement = image.to_cbor_vec();
    document.checksum_file = format!(
        "{}  {}\n",
        hex::encode(Sha256::digest(&document.measurement)),
        dstack_types::SNP_MEASUREMENT_FILENAME
    )
    .into_bytes();
    value["os_image_hash"] = serde_json::Value::String(hex::encode(
        dstack_types::image_hash_from_sha256sum(&document.checksum_file),
    ));
    value["sev_snp_measurement"] =
        serde_json::Value::String(serde_json::to_string(&document).expect("reserialize"));
    value.to_string()
}

/// Replace the embedded MrConfigV3 document with a different one.
fn set_mr_config(config: &str, mr_config_doc: &str) -> String {
    let mut value: serde_json::Value = serde_json::from_str(config).expect("config json");
    value["mr_config"] = serde_json::Value::String(mr_config_doc.to_string());
    value.to_string()
}

#[test]
fn forged_report_bytes_fail_signature_verification() {
    let report = fixture_report();
    // Flip a byte in each signed field (and the signature itself); the VCEK
    // signature over the report must no longer verify.
    // SNP ATTESTATION_REPORT offsets: report_data 0x50, measurement 0x90,
    // host_data 0xC0, signature 0x2A0.
    for (name, offset) in [
        ("report_data", 0x50usize),
        ("measurement", 0x90),
        ("host_data", 0xC0),
        ("signature", 0x2A0),
    ] {
        let mut tampered = report.clone();
        tampered[offset] ^= 0xff;
        let result = verify_amd_snp_attestation(&AmdSnpAttestationInput {
            report: &tampered,
            ask_pem: SEV_ASK_PEM,
            vcek_pem: SEV_VCEK_PEM,
        });
        assert!(
            result.is_err(),
            "tampering the {name} field must invalidate the report signature"
        );
    }

    // A well-formed-length but zeroed report has no valid signature.
    let zeroed = vec![0u8; 1184];
    assert!(
        verify_amd_snp_attestation(&AmdSnpAttestationInput {
            report: &zeroed,
            ask_pem: SEV_ASK_PEM,
            vcek_pem: SEV_VCEK_PEM,
        })
        .is_err(),
        "a zeroed report must not verify"
    );

    // A truncated report must be rejected, not parsed.
    assert!(
        verify_amd_snp_attestation(&AmdSnpAttestationInput {
            report: &report[..200],
            ask_pem: SEV_ASK_PEM,
            vcek_pem: SEV_VCEK_PEM,
        })
        .is_err(),
        "a truncated report must be rejected"
    );
}

#[test]
fn tampered_real_amd_ask_fails_chain_verification() {
    let report = fixture_report();
    let mut ask_der = pem::parse(SEV_ASK_PEM)
        .expect("parse real AMD ASK")
        .into_contents();
    let last = ask_der.last_mut().expect("ASK DER is non-empty");
    *last ^= 1;
    let tampered_ask = pem::encode(&pem::Pem::new("CERTIFICATE", ask_der));

    let error = verify_amd_snp_attestation(&AmdSnpAttestationInput {
        report: &report,
        ask_pem: tampered_ask.as_bytes(),
        vcek_pem: SEV_VCEK_PEM,
    })
    .expect_err("tampered AMD ASK must fail verification");
    assert!(
        error.to_string().contains("cert chain verification"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn wrong_collateral_is_rejected() {
    let report = fixture_report();
    // The ASK presented as the VCEK leaf: the report signature won't verify
    // against the intermediate key.
    assert!(
        verify_amd_snp_attestation(&AmdSnpAttestationInput {
            report: &report,
            ask_pem: SEV_ASK_PEM,
            vcek_pem: SEV_ASK_PEM,
        })
        .is_err(),
        "using the ASK as the VCEK must be rejected"
    );

    // Garbage VCEK PEM.
    let junk = b"-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n";
    assert!(
        verify_amd_snp_attestation(&AmdSnpAttestationInput {
            report: &report,
            ask_pem: SEV_ASK_PEM,
            vcek_pem: junk,
        })
        .is_err(),
        "a malformed VCEK must be rejected"
    );
}

#[test]
fn forged_launch_measurement_is_rejected() {
    let verified = verified_fixture_report();
    let config = fixture_config();
    let mut forged = verified.measurement;
    forged[0] ^= 0xff;
    let err = verify_sev_launch(&forged, &verified.host_data, &config)
        .expect_err("a measurement that disagrees with the launch inputs must reject");
    assert!(
        err.to_string().contains("amd sev-snp measurement mismatch"),
        "unexpected error: {err:?}"
    );
}

#[test]
fn forged_host_data_is_rejected() {
    let verified = verified_fixture_report();
    let config = fixture_config();
    let mut forged = verified.host_data;
    forged[0] ^= 0xff;
    let err = verify_sev_launch(&verified.measurement, &forged, &config)
        .expect_err("host_data that does not bind the mr_config must reject");
    assert!(
        err.to_string().contains("amd sev-snp host_data mismatch"),
        "unexpected error: {err:?}"
    );
}

#[test]
fn tampered_launch_inputs_break_os_image_binding() {
    // Swap in a different kernel hash in the advertised launch inputs: the
    // recomputed measurement no longer equals the hardware MEASUREMENT, so the
    // forged (allow-listed-looking) os_image_hash is never trusted.
    let verified = verified_fixture_report();
    let tampered = with_image_measurement(&fixture_config(), |m| {
        m.kernel_hash = vec![0; 32];
    });
    let err = verify_sev_launch(&verified.measurement, &verified.host_data, &tampered)
        .expect_err("tampered launch inputs must reject");
    assert!(
        err.to_string().contains("amd sev-snp measurement mismatch"),
        "unexpected error: {err:?}"
    );
}

#[test]
fn substituted_mr_config_breaks_host_data_binding() {
    // Present a well-formed but different-identity MrConfigV3 document. The
    // hardware HOST_DATA still binds the original document, so this is rejected.
    let verified = verified_fixture_report();
    let evil = MrConfigV3::new(
        vec![0xab; 20],
        vec![0xcd; 32],
        None,
        KeyProviderKind::None,
        Vec::new(),
        vec![0xef; 20],
    );
    let tampered = set_mr_config(&fixture_config(), &evil.to_canonical_json());
    let err = verify_sev_launch(&verified.measurement, &verified.host_data, &tampered)
        .expect_err("a substituted mr_config must reject");
    assert!(
        err.to_string().contains("amd sev-snp host_data mismatch"),
        "unexpected error: {err:?}"
    );
}

#[test]
fn advertised_os_image_hash_must_match_sha256sum() {
    // A forged top-level os_image_hash is rejected because it must equal
    // sha256(sha256sum.txt) for the supplied measurement material.
    let verified = verified_fixture_report();
    let mut value: serde_json::Value =
        serde_json::from_str(&fixture_config()).expect("config json");
    value["os_image_hash"] = serde_json::Value::String("de".repeat(32));
    let tampered = value.to_string();

    let err = verify_sev_launch(&verified.measurement, &verified.host_data, &tampered)
        .expect_err("a bogus advertised os_image_hash must reject");
    assert!(
        err.to_string()
            .contains("amd sev-snp measurement material does not match os_image_hash"),
        "unexpected error: {err:?}"
    );
}

/// The whole `POST /verify` path, with the SNP report emptied.
///
/// `dstack-verifier` decodes the request body with
/// `VersionedAttestation::from_bytes` and hands the result straight to
/// `verify`, which routes an SNP quote with no `cert_chain` to the AMD KDS
/// branch. That branch used to parse the report without checking its length,
/// and release builds are `panic = "abort"`, so this body took the verifier
/// process down rather than failing one request.
#[tokio::test]
async fn an_empty_snp_report_from_the_verify_body_is_rejected_rather_than_parsed() {
    let VersionedAttestation::V0 { mut attestation } =
        VersionedAttestation::from_scale(SEV_ATTESTATION_BIN).expect("decode VersionedAttestation")
    else {
        panic!("expected V0 attestation");
    };
    let AttestationQuote::DstackAmdSevSnp(quote) = &mut attestation.quote else {
        panic!("expected an AMD SEV-SNP quote");
    };
    quote.report = Vec::new();
    quote.cert_chain = Vec::new();

    let body = attestation
        .into_versioned()
        .to_bytes()
        .expect("encode attestation");
    let verifier = dstack_attest::attestation::AttestationVerifier::new_prod(None)
        .expect("build a production verifier");
    let Err(err) = VersionedAttestation::from_bytes(&body)
        .expect("decode attestation")
        .into_v1()
        .verify(&verifier)
        .await
    else {
        panic!("an empty SNP report must be rejected");
    };
    assert!(
        format!("{err:#}").contains("invalid amd sev-snp report length"),
        "unexpected error: {err:#}"
    );
}

#[test]
fn configured_tcb_requirements_judge_the_real_report() {
    use dstack_attest::attestation::sev_snp_tcb_requirements_from_json;

    let reported = verified_fixture_report().tcb_info.reported;
    // The fixture's CPU is Milan.
    let requirement = |cpuid: &str, microcode: u8| {
        serde_json::json!([{
            "cpuid": cpuid,
            "bootloader": reported.bootloader,
            "tee": reported.tee,
            "snp": reported.snp,
            "microcode": microcode,
        }])
        .to_string()
    };
    let verify = |requirements: &str| {
        sev_snp_qvl::QuoteVerifier::new_prod()
            .with_tcb_requirements(sev_snp_tcb_requirements_from_json(requirements).unwrap())
            .verify(
                &fixture_report(),
                &[SEV_ASK_PEM.to_vec(), SEV_VCEK_PEM.to_vec()],
                &expected_report_data(),
            )
            .expect("verify SEV-SNP attestation offline")
            .tcb_status
    };

    assert_eq!(verify("[]"), "");
    assert_eq!(
        verify(&requirement("00a00f11", reported.microcode)),
        "UpToDate"
    );
    assert_eq!(
        verify(&requirement("00a00f11", reported.microcode + 1)),
        "OutOfDate"
    );
    // Milan-X's minimum says nothing about Milan.
    assert_eq!(verify(&requirement("00a00f12", reported.microcode)), "");
}

#[tokio::test]
async fn mismatched_report_data_is_a_typed_quote_verdict() {
    use dstack_attest::attestation::{map_snp_error, quote_is_verdict};

    let kds = sev_snp_qvl::AmdKdsClient::new().expect("kds client");
    let err = sev_snp_qvl::QuoteVerifier::new_prod()
        .fetch_and_verify(
            &kds,
            &fixture_report(),
            &[SEV_ASK_PEM.to_vec(), SEV_VCEK_PEM.to_vec()],
            &[0xff; 64],
        )
        .await
        .expect_err("wrong report_data must not verify");
    assert!(
        sev_snp_qvl::report_data_mismatch(&err),
        "expected typed ReportDataMismatch, got {err:#}"
    );
    let mapped = map_snp_error(err);
    assert!(quote_is_verdict(&mapped), "{mapped:#}");
}

#[tokio::test]
async fn kds_fetch_failure_is_not_a_quote_verdict() {
    use dstack_attest::attestation::{map_snp_error, quote_is_verdict};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let kds =
        sev_snp_qvl::AmdKdsClient::with_base_url(&format!("http://{addr}")).expect("kds client");
    let err = sev_snp_qvl::QuoteVerifier::new_prod()
        .fetch_and_verify(&kds, &fixture_report(), &[], &[0; 64])
        .await
        .expect_err("unreachable KDS must fail");
    let mapped = map_snp_error(err);
    assert!(!quote_is_verdict(&mapped), "{mapped:#}");
}

#[test]
fn verify_sev_snp_turin_v5_attestation_bin() {
    let versioned = VersionedAttestation::from_scale(SEV_TURIN_V5_ATTESTATION_BIN)
        .expect("decode Turin v5 VersionedAttestation");
    let VersionedAttestation::V0 { attestation } = versioned else {
        panic!("expected V0 attestation");
    };

    assert_eq!(
        attestation.report_data,
        expected_report_data(),
        "outer attestation report_data marker"
    );

    let AttestationQuote::DstackAmdSevSnp(quote) = &attestation.quote else {
        panic!("expected an AMD SEV-SNP quote");
    };
    assert_eq!(quote.report.len(), 1184, "raw SNP report length");
    // Firmware 1.58+ produces version 5 reports with non-zero launch/current
    // mitigation vectors at 0x1f8..0x208, which sev 6.0.0 rejected as reserved.
    assert_eq!(
        u32::from_le_bytes(quote.report[0..4].try_into().unwrap()),
        5,
        "Turin fixture must be a version 5 SNP report"
    );
    assert_ne!(
        u64::from_le_bytes(quote.report[0x1f8..0x200].try_into().unwrap()),
        0,
        "Turin v5 fixture must exercise non-zero launch_mit_vector"
    );
    assert_ne!(
        u64::from_le_bytes(quote.report[0x200..0x208].try_into().unwrap()),
        0,
        "Turin v5 fixture must exercise non-zero current_mit_vector"
    );

    // Offline hardware verification: builtin Turin ARK -> ASK -> VCEK -> v5 report signature.
    let verified = verify_amd_snp_attestation(&AmdSnpAttestationInput {
        report: &quote.report,
        ask_pem: SEV_TURIN_V5_ASK_PEM,
        vcek_pem: SEV_TURIN_V5_VCEK_PEM,
    })
    .expect("verify Turin v5 SEV-SNP attestation offline");

    assert_eq!(
        verified.report_data,
        expected_report_data(),
        "signed report_data marker"
    );
    assert_ne!(verified.measurement, [0u8; 48], "measurement must be set");
    assert_ne!(verified.host_data, [0u8; 32], "host_data must be set");

    // Unverified parsing (used by guest boot + app-info decode) must also accept v5 reports.
    let app_info = attestation
        .decode_app_info(false)
        .expect("decode app_info from Turin v5 attestation");
    assert_eq!(
        hex::encode(&app_info.app_id),
        "d75966d3902db1bf9d7718f092dd35bbf8622297",
        "decoded app_id from Turin v5 attestation"
    );

    // End-to-end offline OS image binding against the native split-measurement config.
    let binding = verify_sev_launch(
        &verified.measurement,
        &verified.host_data,
        &attestation.config,
    )
    .expect("recompute SEV launch + verify os_image_hash for Turin v5");
    let config_value: serde_json::Value =
        serde_json::from_str(&attestation.config).expect("config json");
    assert_eq!(
        hex::encode(&binding.os_image_hash),
        config_value["os_image_hash"]
            .as_str()
            .expect("os_image_hash"),
        "verified os_image_hash"
    );
    assert_eq!(
        binding.mr_config.app_id.as_deref(),
        Some(app_info.app_id.as_slice()),
        "mr_config app_id bound by HOST_DATA"
    );

    // Flipping a byte in the v5 mitigation vector invalidates the VCEK signature.
    let mut tampered = quote.report.clone();
    tampered[0x1f8] ^= 0x01;
    assert!(
        verify_amd_snp_attestation(&AmdSnpAttestationInput {
            report: &tampered,
            ask_pem: SEV_TURIN_V5_ASK_PEM,
            vcek_pem: SEV_TURIN_V5_VCEK_PEM,
        })
        .is_err(),
        "tampering launch_mit_vector in a v5 report must fail signature verification"
    );
}
