// SPDX-FileCopyrightText: © 2024-2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use std::{sync::Arc, time::Duration};

use anyhow::{bail, Context, Result};
use prpc::{
    client::{Error, RequestClient},
    Message,
};
use ra_tls::{attestation::VerifiedAttestation, traits::CertExt};
use reqwest::{tls::TlsInfo, Certificate, Client, Identity, Response};
use serde::{de::DeserializeOwned, Serialize};

use bon::Builder;

pub struct CertInfo {
    pub cert_der: Vec<u8>,
    pub attestation: Option<VerifiedAttestation>,
    pub special_usage: Option<String>,
    pub app_id: Option<Vec<u8>>,
}

type CertValidator = Box<dyn Fn(Option<CertInfo>) -> Result<()> + Send + Sync + 'static>;

#[derive(Builder)]
pub struct RaClientConfig {
    remote_uri: String,
    #[builder(default = false)]
    tls_no_check: bool,
    #[builder(default = true)]
    verify_server_attestation: bool,
    #[builder(default = false)]
    tls_no_check_hostname: bool,
    tls_client_cert: Option<String>,
    tls_client_key: Option<String>,
    tls_ca_cert: Option<String>,
    /// Instead of a CA chain, require at the handshake a server certificate
    /// issued as `PinnedIssuer` says.
    tls_pinned_issuer: Option<PinnedIssuer>,
    #[builder(default = true)]
    tls_built_in_root_certs: bool,
    pccs_url: Option<String>,
    cert_validator: Option<CertValidator>,
}

/// A server certificate a client accepts: a valid leaf with special usage
/// `usage`, signed by `pubkey` (SPKI DER).
#[derive(Debug, Clone)]
pub struct PinnedIssuer {
    pub pubkey: Vec<u8>,
    pub usage: String,
}

impl RaClientConfig {
    pub fn into_client(self) -> Result<RaClient> {
        let mut builder = Client::builder()
            .tls_sni(true)
            .danger_accept_invalid_hostnames(self.tls_no_check_hostname)
            .tls_built_in_root_certs(self.tls_built_in_root_certs)
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(60));
        if self.cert_validator.is_some() {
            builder = builder.tls_info(true);
        }
        if self.tls_pinned_issuer.is_some() {
            // Without TLS, or past a redirect, the request skips the pin.
            if !self.remote_uri.starts_with("https://") {
                bail!("a pinned issuer requires an https URL");
            }
            builder = builder.redirect(reqwest::redirect::Policy::none());
        }
        if self.tls_no_check || self.tls_pinned_issuer.is_some() {
            builder = builder.use_preconfigured_tls(attestation_tls_config(
                self.tls_client_cert.as_deref(),
                self.tls_client_key.as_deref(),
                self.tls_pinned_issuer,
            )?);
        } else if let (Some(cert_pem), Some(key_pem)) = (self.tls_client_cert, self.tls_client_key)
        {
            let identity_pem = format!("{cert_pem}\n{key_pem}");
            let identity =
                Identity::from_pem(identity_pem.as_bytes()).context("Failed to parse identity")?;
            builder = builder.identity(identity);
        }
        if let Some(ca) = self.tls_ca_cert {
            let ca = Certificate::from_pem(ca.as_bytes()).context("Failed to parse CA")?;
            builder = builder.add_root_certificate(ca);
        }
        let client = builder.build().context("failed to create client")?;
        Ok(RaClient {
            remote_uri: self.remote_uri,
            pccs_url: self.pccs_url,
            client,
            cert_validator: self.cert_validator,
            verify_server_attestation: self.verify_server_attestation,
        })
    }
}

/// Attestation is checked on the response, but TLS must still prove possession
/// of the attested certificate key. Reqwest's no-verifier also skips that proof.
///
/// With `pinned`, the server certificate must also match it, so that nothing
/// is sent to a server that fails the pin.
#[derive(Debug)]
struct AttestationServerVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
    pinned: Option<PinnedIssuer>,
}

fn matches_pin(pin: &PinnedIssuer, end_entity: &[u8]) -> bool {
    use x509_parser::prelude::{FromDer, SubjectPublicKeyInfo, X509Certificate};
    let Ok((_, cert)) = X509Certificate::from_der(end_entity) else {
        return false;
    };
    let Ok((_, pubkey)) = SubjectPublicKeyInfo::from_der(&pin.pubkey) else {
        return false;
    };
    !cert.is_ca()
        && cert.validity().is_valid()
        && cert.get_special_usage().ok().flatten().as_deref() == Some(pin.usage.as_str())
        && cert.verify_signature(Some(&pubkey)).is_ok()
}

impl rustls::client::danger::ServerCertVerifier for AttestationServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if let Some(pin) = &self.pinned {
            if !matches_pin(pin, end_entity) {
                return Err(rustls::Error::General(
                    "server certificate does not match the pinned issuer".into(),
                ));
            }
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn attestation_tls_config(
    cert: Option<&str>,
    key: Option<&str>,
    pinned: Option<PinnedIssuer>,
) -> Result<rustls::ClientConfig> {
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AttestationServerVerifier { provider, pinned }));
    match (cert, key) {
        (Some(cert), Some(key)) => builder
            .with_client_auth_cert(
                CertificateDer::pem_slice_iter(cert.as_bytes()).collect::<Result<Vec<_>, _>>()?,
                PrivateKeyDer::from_pem_slice(key.as_bytes())?,
            )
            .context("invalid RA-TLS client identity"),
        (None, None) => Ok(builder.with_no_client_auth()),
        _ => bail!("RA-TLS client identity requires both certificate and key"),
    }
}

pub struct RaClient {
    remote_uri: String,
    pccs_url: Option<String>,
    client: Client,
    cert_validator: Option<CertValidator>,
    verify_server_attestation: bool,
}

impl RaClient {
    pub fn new(remote_uri: String, tls_no_check: bool) -> Result<Self> {
        RaClientConfig::builder()
            .tls_no_check(tls_no_check)
            .remote_uri(remote_uri)
            .build()
            .into_client()
            .context("failed to create client")
    }

    pub fn new_mtls(
        remote_uri: String,
        cert_pem: String,
        key_pem: String,
        pccs_url: Option<String>,
    ) -> Result<Self> {
        RaClientConfig::builder()
            .tls_no_check(true)
            .tls_built_in_root_certs(false)
            .remote_uri(remote_uri)
            .tls_client_cert(cert_pem)
            .tls_client_key(key_pem)
            .maybe_pccs_url(pccs_url)
            .build()
            .into_client()
            .context("failed to create client")
    }

    async fn try_validate_attestation(&self, response: &Response) -> Result<()> {
        let Some(validator) = &self.cert_validator else {
            return Ok(());
        };

        let Some(tls_info) = response.extensions().get::<TlsInfo>() else {
            bail!("No TLS info in response");
        };
        let Some(cert) = tls_info.peer_certificate() else {
            return validator(None);
        };
        let cert_der = cert.to_vec();
        let (_, cert) =
            x509_parser::parse_x509_certificate(cert).context("Failed to parse certificate")?;
        let special_usage = cert
            .get_special_usage()
            .context("Failed to get special usage")?;
        let app_id = cert.get_app_id().context("Failed to get app id")?;
        let attestation = if !self.verify_server_attestation {
            None
        } else {
            match ra_tls::attestation::from_cert(&cert).context("Failed to parse attestation")? {
                None => None,
                Some(attestation) => {
                    let verified_attestation = attestation
                        .into_v1()
                        .verify_with_ra_pubkey(cert.public_key().raw, self.pccs_url.as_deref())
                        .await
                        .context("Failed to verify the attestation report")?;
                    Some(verified_attestation)
                }
            }
        };
        let cert_info = CertInfo {
            cert_der,
            attestation,
            special_usage,
            app_id,
        };
        validator(Some(cert_info))
    }
}

impl RequestClient for RaClient {
    async fn request<T, R>(&self, path: &str, body: T) -> Result<R, Error>
    where
        T: Message + Serialize,
        R: Message + DeserializeOwned,
    {
        let body = serde_json::to_vec(&body).context("Failed to serialize body")?;
        let url = format!("{}/{}?json", self.remote_uri, path);
        let response = self
            .client
            .post(url)
            .body(body)
            .send()
            .await
            .context("Failed to send request")?;

        self.try_validate_attestation(&response)
            .await
            .context("Failed to validate attestation")?;

        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            bail!("Request failed with status={status}, error={body}");
        }
        let body = response
            .bytes()
            .await
            .context("Failed to read response")?
            .to_vec();
        let response = serde_json::from_slice(&body).context("Failed to deserialize response")?;
        Ok(response)
    }
}
