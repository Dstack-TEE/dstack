// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! AMD KDS client for fetching SEV-SNP endorsement collateral.

use std::{fmt, sync::Arc, time::Duration};

use anyhow::{bail, Context, Result};
use moka::future::Cache;
use sev::firmware::guest::AttestationReport;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{
    amd_snp_product_candidates_for_report, certificate_der, collateral_unavailable,
    decode_amd_snp_report, ensure_report_data, parse_certificate,
    verify_amd_snp_attestation_with_cert_chain, verify_certificate_signature, AmdSnpProduct,
    AmdSnpTcbVersion, CertBytes, CertEncoding, CollateralUnavailable, QuoteVerifier,
    VerifiedAmdSnpReport, AMD_KDS_DEFAULT_BASE_URL,
};

#[cfg(test)]
mod tests;

const AMD_KDS_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const AMD_KDS_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const AMD_KDS_CA_CACHE_CAPACITY: u64 = 16;
const AMD_KDS_VCEK_CACHE_CAPACITY: u64 = 1024;
/// AMD reissues each CRL every few weeks; refetch well within that. The
/// certificate chain shares the expiry, so that a replaced ASK is dropped.
const AMD_KDS_CACHE_TTL: Duration = Duration::from_secs(60 * 60);

/// Preserve typed causes when a coalesced cache initialization fails.
#[derive(Debug)]
struct SharedFetchError(Arc<anyhow::Error>);

impl fmt::Display for SharedFetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for SharedFetchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref().as_ref())
    }
}

impl QuoteVerifier {
    async fn check_ask_not_revoked(
        &self,
        kds_client: &AmdKdsClient,
        product: AmdSnpProduct,
        ask: &CertBytes,
    ) -> Result<()> {
        let crl = kds_client.fetch_crl(product).await?;
        let result = self.check_crl(product, ask, &crl, x509_parser::time::ASN1Time::now());
        // Refetch unusable collateral, but keep a valid CRL that revoked the ASK.
        if result.as_ref().is_err_and(collateral_unavailable) {
            kds_client
                .crl_cache
                .invalidate(&AmdKdsCaCacheKey { product })
                .await;
        }
        result
    }

    pub async fn fetch_and_verify(
        &self,
        kds_client: &AmdKdsClient,
        report: &[u8],
        cert_chain: &[Vec<u8>],
        expected_report_data: &[u8; 64],
    ) -> Result<VerifiedAmdSnpReport> {
        if !cert_chain.is_empty() {
            let (product, ask, verified) =
                self.verify_supplied(report, cert_chain, expected_report_data)?;
            self.check_ask_not_revoked(kds_client, product, &ask)
                .await?;
            return Ok(verified);
        }
        let report_obj = decode_amd_snp_report(report)?;
        // The KDS answers 404 for a masked CHIP_ID, which would read as an outage.
        if report_obj.chip_id == [0; 64] {
            bail!("amd sev-snp report masks CHIP_ID, so no VCEK can be fetched for it");
        }
        let mut errors = Vec::new();
        let mut unavailable = None;
        for product in amd_snp_product_candidates_for_report(&report_obj)? {
            match kds_client
                .fetch_collateral_for_product(product, &report_obj)
                .await
            {
                Ok(collateral) => match verify_amd_snp_attestation_with_cert_chain(
                    report,
                    product,
                    self.ark(product),
                    collateral.ask.clone(),
                    collateral.vcek,
                    self.uses_external_root(product),
                    &self.tcb_requirements,
                ) {
                    Ok(verified) => {
                        ensure_report_data(&verified, expected_report_data)?;
                        self.check_ask_not_revoked(kds_client, product, &collateral.ask)
                            .await?;
                        return Ok(verified);
                    }
                    Err(err) => errors.push(format!("{}: {err:#}", product.kds_name())),
                },
                Err(err) => {
                    errors.push(format!("{}: {err:#}", product.kds_name()));
                    if collateral_unavailable(&err) {
                        unavailable = Some(err);
                    }
                }
            }
        }
        let reason = format!("amd sev-snp verification failed: {}", errors.join("; "));
        if let Some(err) = unavailable {
            return Err(err.context(reason));
        }
        bail!(reason)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AmdKdsCollateral {
    ark: CertBytes,
    ask: CertBytes,
    vcek: CertBytes,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AmdKdsCaCacheKey {
    product: AmdSnpProduct,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AmdKdsVcekCacheKey {
    product: AmdSnpProduct,
    /// A VCEK is only good for the ASK that signed it.
    ask: CertBytes,
    chip_id: [u8; 64],
    tcb: AmdSnpTcbVersion,
}

#[derive(Clone)]
pub struct AmdKdsClient {
    base_url: String,
    http_client: reqwest::Client,
    ca_cache: Cache<AmdKdsCaCacheKey, (CertBytes, CertBytes)>,
    vcek_cache: Cache<AmdKdsVcekCacheKey, CertBytes>,
    crl_cache: Cache<AmdKdsCaCacheKey, Vec<u8>>,
}

impl AmdKdsClient {
    pub fn new() -> Result<Self> {
        Self::with_base_url(AMD_KDS_DEFAULT_BASE_URL)
    }

    pub fn with_base_url(base_url: impl AsRef<str>) -> Result<Self> {
        Self::with_cache_ttl(base_url.as_ref(), AMD_KDS_CACHE_TTL)
    }

    fn with_cache_ttl(base_url: &str, ttl: Duration) -> Result<Self> {
        let base_url = normalize_amd_kds_base_url(base_url)?;
        let http_client = reqwest::Client::builder()
            .connect_timeout(AMD_KDS_CONNECT_TIMEOUT)
            .timeout(AMD_KDS_REQUEST_TIMEOUT)
            .build()
            .context("failed to create amd sev-snp KDS HTTP client")?;
        Ok(Self {
            base_url,
            http_client,
            ca_cache: Cache::builder()
                .max_capacity(AMD_KDS_CA_CACHE_CAPACITY)
                .time_to_live(ttl)
                .build(),
            vcek_cache: Cache::new(AMD_KDS_VCEK_CACHE_CAPACITY),
            crl_cache: Cache::builder()
                .max_capacity(AMD_KDS_CA_CACHE_CAPACITY)
                .time_to_live(ttl)
                .build(),
        })
    }

    async fn fetch_collateral_for_product(
        &self,
        product: AmdSnpProduct,
        report: &AttestationReport,
    ) -> Result<AmdKdsCollateral> {
        let (ark, ask) = self.fetch_ca_chain(product).await?;
        let mut chip_id = [0u8; 64];
        chip_id.copy_from_slice(
            report
                .chip_id
                .as_ref()
                .get(..64)
                .context("amd sev-snp chip_id too short")?,
        );
        let vcek = self
            .fetch_vcek(product, &ask, &chip_id, report.reported_tcb.into())
            .await?;
        Ok(AmdKdsCollateral { ark, ask, vcek })
    }

    async fn fetch_ca_chain(&self, product: AmdSnpProduct) -> Result<(CertBytes, CertBytes)> {
        let key = AmdKdsCaCacheKey { product };
        self.ca_cache
            .try_get_with(key, async {
                let url = join_amd_kds_url(
                    &self.base_url,
                    &format!("{}/cert_chain", product.kds_name()),
                );
                let chain = self.fetch_url(&url, "cert_chain").await?;
                let ask = extract_ark_ask_from_amd_kds_cert_chain(&chain)
                    .and_then(|(_fetched_ark, ask)| {
                        parse_certificate(&ask, "ask")?;
                        Ok(ask)
                    })
                    .map_err(|err| CollateralUnavailable::unusable(product, "cert_chain", err))?;
                Ok::<_, anyhow::Error>((product.builtin_ark(), ask))
            })
            .await
            .map_err(|err| SharedFetchError(err).into())
    }

    async fn fetch_crl(&self, product: AmdSnpProduct) -> Result<Vec<u8>> {
        self.crl_cache
            .try_get_with(AmdKdsCaCacheKey { product }, async {
                let url = join_amd_kds_url(&self.base_url, &format!("{}/crl", product.kds_name()));
                self.fetch_url(&url, "crl").await
            })
            .await
            .map_err(|err| SharedFetchError(err).into())
    }

    async fn fetch_vcek(
        &self,
        product: AmdSnpProduct,
        ask: &CertBytes,
        chip_id: &[u8; 64],
        tcb: AmdSnpTcbVersion,
    ) -> Result<CertBytes> {
        let key = AmdKdsVcekCacheKey {
            product,
            ask: ask.clone(),
            chip_id: *chip_id,
            tcb,
        };
        self.vcek_cache
            .try_get_with(key, async {
                let vcek_url = amd_kds_vcek_url_with_base(&self.base_url, product, chip_id, tcb)?;
                let vcek = CertBytes {
                    bytes: self.fetch_url(&vcek_url, "vcek").await?,
                    encoding: CertEncoding::Der,
                };
                parse_certificate(&vcek, "vcek")
                    .and_then(|_| verify_vcek_signature(ask, &vcek))
                    .map_err(|err| CollateralUnavailable::unusable(product, "vcek", err))?;
                Ok::<_, anyhow::Error>(vcek)
            })
            .await
            .map_err(|err| SharedFetchError(err).into())
    }

    async fn fetch_url(&self, url: &str, label: &str) -> Result<Vec<u8>> {
        let result = async {
            Ok(self
                .http_client
                .get(url)
                .send()
                .await
                .with_context(|| format!("failed to request amd sev-snp {label} from {url}"))?
                .error_for_status()
                .with_context(|| format!("amd sev-snp {label} request failed for {url}"))?
                .bytes()
                .await
                .with_context(|| format!("failed to read amd sev-snp {label} response"))?
                .to_vec())
        }
        .await;
        result.map_err(|err| CollateralUnavailable(err).into())
    }
}

/// Keeps a VCEK of a replaced ASK out of the cache. Verification still checks the
/// whole chain.
fn verify_vcek_signature(ask: &CertBytes, vcek: &CertBytes) -> Result<()> {
    let vcek_der = certificate_der(vcek)?;
    let (_, vcek) = X509Certificate::from_der(&vcek_der).context("failed to parse VCEK X.509")?;
    verify_certificate_signature(&certificate_der(ask)?, &vcek)
        .context("VCEK is not signed by the ASK")
}

fn normalize_amd_kds_base_url(base_url: &str) -> Result<String> {
    let base_url = base_url.trim().trim_end_matches('/').to_string();
    if base_url.is_empty() {
        bail!("amd sev-snp KDS base URL is empty");
    }
    Ok(base_url)
}

fn join_amd_kds_url(base_url: &str, path: &str) -> String {
    format!(
        "{}/{}",
        base_url.trim().trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

fn amd_kds_vcek_url_with_base(
    base_url: &str,
    product: AmdSnpProduct,
    chip_id: &[u8; 64],
    tcb: AmdSnpTcbVersion,
) -> Result<String> {
    let url = match product {
        AmdSnpProduct::Turin => {
            let fmc = tcb
                .fmc
                .context("amd sev-snp Turin VCEK request requires reported FMC TCB")?;
            join_amd_kds_url(
                base_url,
                &format!(
                    "{}/{}?fmcSPL={}&blSPL={}&teeSPL={}&snpSPL={}&ucodeSPL={}",
                    product.kds_name(),
                    hex::encode(&chip_id[..8]),
                    fmc,
                    tcb.bootloader,
                    tcb.tee,
                    tcb.snp,
                    tcb.microcode
                ),
            )
        }
        AmdSnpProduct::Milan | AmdSnpProduct::Genoa => join_amd_kds_url(
            base_url,
            &format!(
                "{}/{}?blSPL={}&teeSPL={}&snpSPL={}&ucodeSPL={}",
                product.kds_name(),
                hex::encode(chip_id),
                tcb.bootloader,
                tcb.tee,
                tcb.snp,
                tcb.microcode
            ),
        ),
    };
    Ok(url)
}

fn extract_ark_ask_from_amd_kds_cert_chain(chain: &[u8]) -> Result<(CertBytes, CertBytes)> {
    let certs = extract_pem_certs(chain)?;
    if certs.len() < 2 {
        bail!("amd sev-snp cert_chain must contain ASK and ARK certificates");
    }
    Ok((
        CertBytes {
            bytes: certs[1].clone(),
            encoding: CertEncoding::Pem,
        },
        CertBytes {
            bytes: certs[0].clone(),
            encoding: CertEncoding::Pem,
        },
    ))
}

fn extract_pem_certs(chain: &[u8]) -> Result<Vec<Vec<u8>>> {
    let chain = std::str::from_utf8(chain).context("amd sev-snp cert_chain is not utf-8 pem")?;
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let mut rest = chain;
    let mut certs = Vec::new();
    while let Some(start) = rest.find(begin) {
        let after_start = &rest[start..];
        let cert_end = after_start
            .find(end)
            .map(|idx| idx + end.len())
            .context("amd sev-snp cert_chain has unterminated certificate")?;
        let mut cert = after_start.as_bytes()[..cert_end].to_vec();
        cert.push(b'\n');
        certs.push(cert);
        rest = &after_start[cert_end..];
    }
    if certs.is_empty() {
        bail!("amd sev-snp cert_chain missing certificates");
    }
    Ok(certs)
}
