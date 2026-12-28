// SPDX-FileCopyrightText: © 2024-2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use std::{net::IpAddr, sync::Arc};

use anyhow::{Context, Result};
use clap::Parser;
use dstack_attest::attestation::AttestationVerifierConfig;
use dstack_verifier::{
    CvmVerifier, VerificationDetails, VerificationRequest, VerificationResponse,
};
use figment::{
    providers::{Env, Format, Toml},
    Figment,
};
use ra_tls::attestation::AttestationVerifier;
use rocket::{fairing::AdHoc, get, http::Status, post, response::status, serde::json::Json, State};
use serde::{Deserialize, Serialize};
use tracing::{error, info};

#[derive(Parser)]
#[command(name = "dstack-verifier")]
#[command(about = "HTTP server providing CVM verification services")]
struct Cli {
    /// Path to the configuration file [default: dstack-verifier.toml, if it exists]
    #[arg(short, long)]
    config: Option<String>,

    /// Oneshot mode: verify a single report JSON file and exit
    #[arg(long, value_name = "FILE")]
    verify: Option<String>,

    /// Oneshot mode: verify a DER or PEM RA-TLS certificate and exit
    #[arg(long, value_name = "FILE")]
    verify_cert: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub address: String,
    pub port: u16,
    pub image_cache_dir: String,
    #[serde(default)]
    pub attestation: AttestationVerifierConfig,
    pub image_download_url: String,
    pub image_download_timeout_secs: u64,
}

impl Config {
    fn validate(&self) -> Result<()> {
        self.address
            .parse::<IpAddr>()
            .with_context(|| format!("invalid verifier address: {}", self.address))?;
        anyhow::ensure!(self.port != 0, "verifier port must not be zero");
        anyhow::ensure!(
            !self.image_cache_dir.trim().is_empty(),
            "image_cache_dir must not be empty"
        );
        anyhow::ensure!(
            self.image_download_timeout_secs > 0,
            "image_download_timeout_secs must be greater than zero"
        );
        anyhow::ensure!(
            self.image_download_url.contains("{OS_IMAGE_HASH}"),
            "image_download_url must contain {{OS_IMAGE_HASH}}"
        );
        anyhow::ensure!(
            self.image_download_url.starts_with("http://")
                || self.image_download_url.starts_with("https://"),
            "image_download_url must use http or https"
        );
        let probe_url = self
            .image_download_url
            .replace("{OS_IMAGE_HASH}", &"00".repeat(32));
        let parsed = reqwest::Url::parse(&probe_url).context("invalid image_download_url")?;
        debug_assert!(matches!(parsed.scheme(), "http" | "https"));
        Ok(())
    }
}

fn config_figment(config_file: Option<&str>) -> Figment {
    let file = match config_file {
        // The operator named this file, so it has to be there. `Toml::file`
        // takes a file it does not find for an empty one, and looks for a
        // relative path in the parent directories too.
        Some(path) => Toml::file_exact(path),
        None => Toml::file("dstack-verifier.toml"),
    };
    Figment::new()
        .merge(Toml::string(include_str!("../dstack-verifier.toml")))
        .merge(file)
        .merge(Env::prefixed("DSTACK_VERIFIER_").split("__"))
}

fn load_config(figment: &Figment) -> Result<Config> {
    let config: Config = figment.extract().context("Failed to load configuration")?;
    config.validate()?;
    Ok(config)
}

#[post("/verify", data = "<request>")]
async fn verify_cvm(
    verifier: &State<Arc<CvmVerifier>>,
    request: Json<VerificationRequest>,
) -> status::Custom<Json<VerificationResponse>> {
    match verifier.verify(request.into_inner()).await {
        Ok(response) => status::Custom(Status::Ok, Json(response)),
        Err(e) => {
            error!("Verification failed: {:?}", e);
            let status = if sev_snp_qvl::collateral_unavailable(&e) {
                Status::ServiceUnavailable
            } else {
                Status::InternalServerError
            };
            status::Custom(
                status,
                Json(VerificationResponse {
                    is_valid: false,
                    details: VerificationDetails::default(),
                    reason: Some(format!("Internal error: {}", e)),
                }),
            )
        }
    }
}

#[get("/health")]
fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
        "service": "dstack-verifier"
    }))
}

async fn run_oneshot(file_path: &str, config: &Config) -> anyhow::Result<bool> {
    use std::fs;

    info!("Running in oneshot mode for file: {}", file_path);

    // Read the JSON file
    let content = fs::read_to_string(file_path)
        .map_err(|e| anyhow::anyhow!("Failed to read file {}: {}", file_path, e))?;

    // Parse as VerificationRequest
    let request: VerificationRequest = serde_json::from_str(&content)
        .map_err(|e| anyhow::anyhow!("Failed to parse JSON: {}", e))?;

    // Create verifier
    let verifier = CvmVerifier::new(
        config.image_cache_dir.clone(),
        config.image_download_url.clone(),
        std::time::Duration::from_secs(config.image_download_timeout_secs),
        Arc::new(AttestationVerifier::load(&config.attestation)?),
    );

    // Run verification
    info!("Starting verification...");
    let response = verifier.verify(request).await?;

    // Persist response next to the input file for convenience
    let output_path = format!("{file_path}.verification.json");
    let serialized = serde_json::to_string_pretty(&response)
        .map_err(|e| anyhow::anyhow!("Failed to encode verification result: {}", e))?;
    fs::write(&output_path, serialized).map_err(|e| {
        anyhow::anyhow!(
            "Failed to write verification result to {}: {}",
            output_path,
            e
        )
    })?;
    info!("Stored verification result at {}", output_path);

    // Emit exactly one machine-readable document on stdout.
    println!("{}", serde_json::to_string(&response)?);
    Ok(response.is_valid)
}

fn verify_certificate_profile(cert_der: &[u8]) -> anyhow::Result<()> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
        .context("failed to parse X.509 certificate")?;
    cert.verify_signature(None)
        .context("certificate self-signature verification failed")?;
    if !cert.validity().is_valid() {
        anyhow::bail!("certificate is outside its validity period");
    }
    let key_usage = cert
        .key_usage()
        .context("failed to decode certificate key usage")?
        .context("certificate key usage extension missing")?;
    if !key_usage.value.digital_signature() {
        anyhow::bail!("certificate key usage does not permit digital signatures");
    }
    let extended = cert
        .extended_key_usage()
        .context("failed to decode certificate extended key usage")?
        .context("certificate extended key usage extension missing")?;
    if !extended.value.server_auth && !extended.value.client_auth {
        anyhow::bail!(
            "certificate extended key usage permits neither server nor client authentication"
        );
    }
    let san = cert
        .subject_alternative_name()
        .context("failed to decode certificate SAN")?
        .context("certificate SAN extension missing")?;
    if san.value.general_names.is_empty() {
        anyhow::bail!("certificate SAN extension is empty");
    }
    Ok(())
}

async fn verify_certificate(
    cert: Vec<u8>,
    config: &Config,
    attestation_verifier: &Arc<AttestationVerifier>,
) -> Result<serde_json::Value> {
    let cert_der = if cert.starts_with(b"-----BEGIN") {
        let (_, pem) =
            x509_parser::pem::parse_x509_pem(&cert).context("failed to parse PEM certificate")?;
        pem.contents
    } else {
        cert
    };
    verify_certificate_profile(&cert_der)?;

    let verified = ra_tls::attestation::verify_der(&cert_der, attestation_verifier.as_ref())
        .await
        .context("failed to verify RA-TLS certificate")?;

    let app_info = verified
        .decode_app_info(false)
        .and_then(|info| Ok((info, verified.attestation.decode_app_epoch()?)));
    // Bind the reported os_image_hash to the attested boot measurement. For
    // every platform except TDX legacy this is a self-contained check (no image
    // download); relying parties should only trust `os_image_hash` when
    // `os_image_hash_verified` is true.
    let os_image_hash_verified =
        verify_cert_os_image_hash(&verified.attestation, config, attestation_verifier).await;
    Ok(cert_oneshot_result(
        verified.attestation.quote.variant(),
        &verified.attestation.report_data,
        &verified.public_key_der,
        app_info,
        os_image_hash_verified,
    ))
}

async fn run_cert_oneshot(file_path: &str, config: &Config) -> anyhow::Result<()> {
    use std::fs;

    info!(
        "running in certificate oneshot mode for file: {}",
        file_path
    );

    let cert = fs::read(file_path)
        .map_err(|e| anyhow::anyhow!("failed to read certificate {}: {}", file_path, e))?;
    let attestation_verifier = Arc::new(AttestationVerifier::load(&config.attestation)?);
    let output = match verify_certificate(cert, config, &attestation_verifier).await {
        Ok(output) => output,
        Err(err) if sev_snp_qvl::collateral_unavailable(&err) => return Err(err),
        Err(err) => serde_json::json!({
            "is_valid": false,
            "reason": format!("{err:#}"),
            "details": {},
        }),
    };

    println!("{}", serde_json::to_string_pretty(&output)?);

    let output_path = format!("{file_path}.ratls-verification.json");
    fs::write(&output_path, serde_json::to_string_pretty(&output)?).map_err(|e| {
        anyhow::anyhow!(
            "failed to write certificate verification result to {}: {}",
            output_path,
            e
        )
    })?;
    info!("stored certificate verification result at {}", output_path);

    if output["is_valid"] != serde_json::json!(true) {
        anyhow::bail!("{}", output["reason"].as_str().unwrap_or("invalid"));
    }
    Ok(())
}

/// Render the `--verify-cert` result.
///
/// `is_valid` is the one field a relying party reads, so it has to cover every
/// step that ran, not just the signature check. App-info decoding is one of
/// those steps: a certificate whose attested app identity does not decode has
/// no `app_id`, `compose_hash` or `os_image_hash` to act on, and reporting it
/// as valid with a null `app_info` puts the burden of noticing on the caller.
/// Same shape as the HTTP `/verify` response: `is_valid` plus a `reason`.
fn cert_oneshot_result(
    tee_variant: ra_tls::attestation::TeeVariant,
    report_data: &[u8],
    public_key_der: &[u8],
    app_info: Result<(ra_tls::attestation::AppInfo, Option<u32>)>,
    os_image_hash_verified: bool,
) -> serde_json::Value {
    let reason = app_info
        .as_ref()
        .err()
        .map(|err| format!("failed to decode app info from the certificate: {err:#}"));
    serde_json::json!({
        "is_valid": reason.is_none(),
        "reason": reason,
        "details": {
            "tee_variant": tee_variant,
            "report_data": hex::encode(report_data),
            "public_key_der": hex::encode(public_key_der),
            "app_epoch": app_info.as_ref().ok().and_then(|(_, app_epoch)| *app_epoch),
            "app_info": app_info.ok().map(|(info, _)| serde_json::json!({
                "app_id": hex::encode(info.app_id),
                "compose_hash": hex::encode(info.compose_hash),
                "instance_id": hex::encode(info.instance_id),
                "device_id": hex::encode(info.device_id),
                "mr_system": hex::encode(info.mr_system),
                "mr_aggregated": hex::encode(info.mr_aggregated),
                "os_image_hash": hex::encode(info.os_image_hash),
                "os_image_hash_verified": os_image_hash_verified,
                "key_provider_info": hex::encode(info.key_provider_info),
            })),
        }
    })
}

/// Verify that an RA-TLS certificate's `os_image_hash` is bound to its attested
/// boot measurement.
///
/// Returns `true` only when the binding checks out. Returns `false` for TDX
/// legacy (whose binding needs an image download that this oneshot mode does not
/// perform) and for any binding failure. Every other platform — AWS NitroTPM,
/// SEV-SNP, Nitro Enclave, GCP TDX, and TDX lite — is verified from
/// self-contained material carried in the attestation, without network access.
async fn verify_cert_os_image_hash(
    attestation: &ra_tls::attestation::VerifiedAttestation,
    config: &Config,
    attestation_verifier: &Arc<AttestationVerifier>,
) -> bool {
    use ra_tls::attestation::AttestationQuote;
    // Only TDX legacy verification downloads the image; skip it here and report
    // the os_image_hash as unverified rather than fetching an image.
    let needs_image_download = matches!(attestation.quote, AttestationQuote::DstackTdx(_))
        && attestation
            .decode_vm_config("")
            .map(|vm_config| vm_config.tdx_attestation_variant.is_legacy())
            .unwrap_or(true);
    if needs_image_download {
        return false;
    }
    let verifier = CvmVerifier::new(
        config.image_cache_dir.clone(),
        config.image_download_url.clone(),
        std::time::Duration::from_secs(config.image_download_timeout_secs),
        attestation_verifier.clone(),
    );
    let mut details = VerificationDetails::default();
    verifier
        .verify_os_image_hash(String::new(), attestation, &mut details)
        .await
        .is_ok()
}

fn remove_file_if_exists(path: &str) -> Result<()> {
    if fs_err::exists(path)? {
        fs_err::remove_file(path)?;
    }
    Ok(())
}

#[rocket::main]
async fn main() -> Result<()> {
    {
        use tracing_subscriber::{fmt, EnvFilter};
        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
        fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(std::io::stderr)
            .init();
    }

    let cli = Cli::parse();
    // The result of an earlier run must not pass for the result of this one.
    if let Some(file_path) = &cli.verify {
        remove_file_if_exists(&format!("{file_path}.verification.json"))?;
    }
    if let Some(file_path) = &cli.verify_cert {
        remove_file_if_exists(&format!("{file_path}.ratls-verification.json"))?;
    }

    let config_figment = config_figment(cli.config.as_deref());
    let config = load_config(&config_figment)?;
    // Check for oneshot modes
    if let Some(file_path) = cli.verify {
        let (response, exit_code) = match run_oneshot(&file_path, &config).await {
            Ok(is_valid) => (None, if is_valid { 0 } else { 1 }),
            Err(error) => {
                error!("Oneshot verification failed: {error:#}");
                (
                    Some(VerificationResponse {
                        is_valid: false,
                        details: VerificationDetails::default(),
                        reason: Some(format!("Internal error: {error:#}")),
                    }),
                    1,
                )
            }
        };
        if let Some(response) = response {
            println!("{}", serde_json::to_string(&response)?);
        }
        std::process::exit(exit_code);
    }
    if let Some(file_path) = cli.verify_cert {
        if let Err(e) = run_cert_oneshot(&file_path, &config).await {
            error!("certificate verification failed: {:#}", e);
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    let verifier = Arc::new(CvmVerifier::new(
        config.image_cache_dir.clone(),
        config.image_download_url.clone(),
        std::time::Duration::from_secs(config.image_download_timeout_secs),
        Arc::new(AttestationVerifier::load(&config.attestation)?),
    ));

    let rocket_figment = Figment::from(rocket::Config::default()).merge(config_figment);
    rocket::custom(rocket_figment)
        .mount("/", rocket::routes![verify_cvm, health])
        .manage(verifier)
        .attach(AdHoc::on_liftoff("Startup", |_| {
            Box::pin(async {
                info!("dstack-verifier started successfully");
            })
        }))
        .launch()
        .await
        .map_err(|err| anyhow::anyhow!("launch rocket failed: {err:?}"))?;
    Ok(())
}

#[cfg(test)]
mod config_tests {
    use super::*;

    #[rocket::async_test]
    async fn unavailable_collateral_is_503_but_invalid_quote_stays_invalid() {
        use ra_tls::attestation::{AttestationQuote, VersionedAttestation};
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = AttestationVerifierConfig::default();
        config.urls.amd_kds = Some(format!("http://{}", listener.local_addr().unwrap()));
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = [0; 4096];
            stream.read(&mut buffer).await.unwrap();
            stream.write_all(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
        });
        let verifier = Arc::new(CvmVerifier::new(
            String::new(),
            String::new(),
            std::time::Duration::from_secs(1),
            Arc::new(AttestationVerifier::load(&config).unwrap()),
        ));
        let client = rocket::local::asynchronous::Client::tracked(
            rocket::build()
                .manage(verifier)
                .mount("/", rocket::routes![verify_cvm]),
        )
        .await
        .unwrap();
        let mut request: VerificationRequest =
            serde_json::from_str(include_str!("../fixtures/sev-snp-attestation.json")).unwrap();
        let mut attestation =
            VersionedAttestation::from_bytes(request.attestation.as_ref().unwrap())
                .unwrap()
                .into_v1()
                .try_into_legacy()
                .unwrap();
        let AttestationQuote::DstackAmdSevSnp(quote) = &mut attestation.quote else {
            panic!("SNP fixture")
        };
        let original_chain = std::mem::take(&mut quote.cert_chain);
        request.attestation = Some(attestation.clone().into_versioned().to_bytes().unwrap());
        let response = client.post("/verify").json(&request).dispatch().await;
        assert_eq!(response.status(), Status::ServiceUnavailable);
        server.await.unwrap();

        // A real signature failure with supplied collateral must not become
        // retryable or contact the (now closed) certificate server.
        let AttestationQuote::DstackAmdSevSnp(quote) = &mut attestation.quote else {
            unreachable!()
        };
        quote.cert_chain = original_chain;
        quote.report[672] ^= 1; // SNP report signature r component
        request.attestation = Some(attestation.into_versioned().to_bytes().unwrap());
        let response = client.post("/verify").json(&request).dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        let body: serde_json::Value = response.into_json().await.unwrap();
        assert_eq!(body["is_valid"], false);
        assert_eq!(body["details"]["quote_verified"], false);
    }

    fn valid_config(extra: &str) -> String {
        format!(
            r#"address = "127.0.0.1"
port = 18080
image_cache_dir = "/tmp/dstack-verifier-config-test"
image_download_url = "http://127.0.0.1:18081/{{OS_IMAGE_HASH}}.tar.gz"
image_download_timeout_secs = 7
{extra}
"#
        )
    }

    #[test]
    fn config_file_precedence_validation_and_unknown_field_matrix() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("verifier.toml");
        let load = || load_config(&config_figment(path.to_str()));
        std::fs::write(&path, valid_config("")).unwrap();
        let loaded = load().unwrap();
        assert_eq!(loaded.address, "127.0.0.1");
        assert_eq!(loaded.port, 18080);
        assert_eq!(loaded.image_download_timeout_secs, 7);

        for (name, body, expected) in [
            (
                "zero-port",
                valid_config("").replace("port = 18080", "port = 0"),
                "port must not be zero",
            ),
            (
                "empty-cache",
                valid_config("").replace("/tmp/dstack-verifier-config-test", ""),
                "image_cache_dir must not be empty",
            ),
            (
                "zero-timeout",
                valid_config("").replace("timeout_secs = 7", "timeout_secs = 0"),
                "must be greater than zero",
            ),
            (
                "missing-placeholder",
                valid_config("").replace("/{OS_IMAGE_HASH}.tar.gz", "/image.tar.gz"),
                "must contain {OS_IMAGE_HASH}",
            ),
            (
                "invalid-scheme",
                valid_config("").replace("http://", "file://"),
                "must use http or https",
            ),
            (
                "unknown-field",
                valid_config("unknown_policy = true"),
                "unknown field",
            ),
        ] {
            std::fs::write(&path, body).unwrap();
            let error = load().expect_err(name);
            assert!(format!("{error:#}").contains(expected), "{name}: {error:#}");
        }

        std::fs::write(&path, valid_config("")).unwrap();
        assert_eq!(load().unwrap().port, 18080);
    }

    #[test]
    fn a_named_config_file_has_to_exist_where_it_is_named() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("dstack-verifier.toml");
        // Tests run in the crate directory; the second path exists relative to
        // its parent only.
        for path in [missing.to_str().unwrap(), "verifier/dstack-verifier.toml"] {
            let config = load_config(&config_figment(Some(path)));
            let error = format!("{:#}", config.expect_err("ran on another config"));
            assert!(error.contains("No such file"), "{error}");
            assert!(error.contains("dstack-verifier.toml"), "{error}");
        }
    }

    #[test]
    fn a_named_config_file_may_be_a_pipe() {
        use std::{io::Write, os::fd::AsRawFd};

        let (reader, mut writer) = std::io::pipe().unwrap();
        writer.write_all(valid_config("").as_bytes()).unwrap();
        drop(writer);
        let path = format!("/dev/fd/{}", reader.as_raw_fd());
        let config = load_config(&config_figment(Some(&path))).unwrap();
        assert_eq!(config.port, 18080);
    }
}

#[cfg(test)]
mod cert_oneshot_result_tests {
    use super::*;
    use ra_tls::attestation::{AppInfo, TeeVariant};

    fn app_info() -> AppInfo {
        serde_json::from_value(serde_json::json!({
            "app_id": "00".repeat(20),
            "compose_hash": "11".repeat(32),
            "instance_id": "22".repeat(20),
            "device_id": "33".repeat(32),
            "mr_system": "44".repeat(32),
            "mr_aggregated": "55".repeat(32),
            "os_image_hash": "66".repeat(32),
            "key_provider_info": "",
        }))
        .unwrap()
    }

    /// `is_valid` is the field a relying party branches on, so it must not say
    /// "valid" about a certificate whose app identity never decoded -- the
    /// result then carries no app_id, compose_hash or os_image_hash at all.
    #[test]
    fn a_certificate_whose_app_info_does_not_decode_is_not_reported_valid() {
        let valid = cert_oneshot_result(
            TeeVariant::DstackTdx,
            &[0u8; 64],
            b"spki",
            Ok((app_info(), Some(2))),
            true,
        );
        assert_eq!(valid["is_valid"], serde_json::json!(true));
        assert_eq!(valid["details"]["app_epoch"], serde_json::json!(2));
        assert_eq!(valid["reason"], serde_json::Value::Null);
        assert_eq!(
            valid["details"]["app_info"]["compose_hash"],
            "11".repeat(32)
        );

        let undecodable = cert_oneshot_result(
            TeeVariant::DstackTdx,
            &[0u8; 64],
            b"spki",
            Err(anyhow::anyhow!("no app-id event")),
            true,
        );
        assert_eq!(undecodable["is_valid"], serde_json::json!(false));
        assert!(undecodable["reason"]
            .as_str()
            .unwrap()
            .contains("no app-id event"));
        assert_eq!(
            undecodable["details"]["app_info"],
            serde_json::Value::Null,
            "there is no app info to report"
        );
    }
}

#[cfg(test)]
mod certificate_profile_tests {
    use super::*;
    use ra_tls::cert::CertRequest;
    use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
    use std::time::{Duration, SystemTime};

    fn certificate(not_before: SystemTime, not_after: SystemTime) -> Vec<u8> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let alt_names = vec!["clock-boundary.example.test".to_string()];
        CertRequest::builder()
            .key(&key)
            .subject("clock-boundary.example.test")
            .alt_names(&alt_names)
            .usage_server_auth(true)
            .not_before(not_before)
            .not_after(not_after)
            .build()
            .self_signed()
            .unwrap()
            .der()
            .to_vec()
    }

    #[test]
    fn certificate_profile_rejects_expired_and_future_certificates() {
        let now = SystemTime::now();
        let hour = Duration::from_secs(60 * 60);

        let expired = certificate(now - hour * 2, now - hour);
        let future = certificate(now + hour, now + hour * 2);
        let current = certificate(now - hour, now + hour);

        for invalid in [&expired, &future] {
            let error = verify_certificate_profile(invalid).unwrap_err();
            assert!(
                format!("{error:#}").contains("outside its validity period"),
                "unexpected validity diagnostic: {error:#}"
            );
        }
        verify_certificate_profile(&current).unwrap();
    }
}
