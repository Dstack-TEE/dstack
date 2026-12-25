// SPDX-FileCopyrightText: © 2024-2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use crate::utils::{deserialize_json_file, sha256, SysConfig};
use anyhow::{anyhow, bail, Context, Result};
use dcap_qvl::collateral::{CollateralClient, PHALA_PCCS_URL};
use dstack_types::{
    shared_filenames::{HOST_SHARED_DIR, SYS_CONFIG},
    Platform,
};
use host_api::{
    client::{new_client, DefaultClient, StatusError},
    GetSealingKeyResponse, Notification,
};
use key_provider_client::sealing::{public_key_binding, response_binding, XWingKeyPair, KEM_XWING};
use ra_tls::attestation::validate_tcb;
use sodiumbox::{generate_keypair, open_sealed_box, PublicKey, StaticSecret, PUBLICKEYBYTES};
use tracing::warn;
use zeroize::Zeroizing;

const HOST_API_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const PCCS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

pub(crate) struct KeyProvision {
    pub sk: Zeroizing<[u8; 32]>,
    pub mr: [u8; 32],
}

pub(crate) struct HostApi {
    client: Option<DefaultClient>,
    pccs_url: Option<String>,
    platform: Platform,
}

impl Default for HostApi {
    fn default() -> Self {
        Self::new(None, None)
    }
}

impl HostApi {
    pub fn new(base_url: Option<String>, pccs_url: Option<String>) -> Self {
        Self {
            client: base_url.map(new_client),
            pccs_url,
            platform: Platform::detect_or_dstack(),
        }
    }

    #[cfg(test)]
    pub fn on_platform(self, platform: Platform) -> Self {
        Self { platform, ..self }
    }

    pub fn load_or_default(url: Option<String>) -> Result<Self> {
        let api = match url {
            Some(url) => Self::new(Some(url), None),
            None => {
                let local_config: SysConfig =
                    deserialize_json_file(format!("{HOST_SHARED_DIR}/{SYS_CONFIG}"))?;
                let pccs = local_config.collateral_urls().pccs;
                Self::new(local_config.host_api_url, pccs)
            }
        };
        Ok(api)
    }

    pub async fn notify(&self, event: &str, payload: &str) -> Result<()> {
        match self.platform {
            Platform::Dstack => {}
            Platform::Gcp | Platform::NitroEnclave | Platform::AwsEc2 => {
                // Skip notify on unsupported platforms
                return Ok(());
            }
        }
        let Some(client) = &self.client else {
            return Ok(());
        };
        tokio::time::timeout(
            HOST_API_TIMEOUT,
            client.notify(Notification {
                event: event.to_string(),
                payload: payload.to_string(),
            }),
        )
        .await
        .context("Timed out notifying Host API")??;
        Ok(())
    }

    /// Close the host's env update window for this boot, handing it the env
    /// re-encrypted to the current root epoch, or an empty one when nothing
    /// changed. An error means the window may still be open.
    pub async fn update_sealed_env(&self, sealed_env: Vec<u8>) -> Result<()> {
        if !matches!(self.platform, Platform::Dstack) {
            return Ok(());
        }
        let Some(client) = &self.client else {
            return Ok(());
        };
        let response = tokio::time::timeout(
            HOST_API_TIMEOUT,
            client.update_sealed_env(host_api::SealedEnv { sealed_env }),
        )
        .await
        .context("Timed out updating the sealed env on the host")?;
        match response {
            // A VMM predating UpdateSealedEnv has no window to close.
            Err(err) if is_unknown_method(&err) => Ok(()),
            response => response.map(drop),
        }
    }

    pub async fn notify_q(&self, event: &str, payload: &str) {
        if let Err(err) = self.notify(event, payload).await {
            warn!("Failed to notify event {event} to host: {:?}", err);
        }
    }

    pub async fn get_sealing_key(&self) -> Result<KeyProvision> {
        let keys = SealingKeyRequestKeys::generate();
        let quote = tdx_attest::get_quote(&keys.report_data()).context("Failed to get quote")?;
        let Some(client) = &self.client else {
            return Err(anyhow!("Host API client not initialized"));
        };
        let provision = tokio::time::timeout(
            HOST_API_TIMEOUT,
            client.get_sealing_key(host_api::GetSealingKeyRequest {
                quote: quote.to_vec(),
                xwing_public_key: keys.xwing.public_key().to_vec(),
            }),
        )
        .await
        .context("Timed out requesting sealing key from Host API")?
        .map_err(|err| anyhow!("Failed to get sealing key: {err:?}"))?;

        // verify the key provider quote
        let pccs_url = self
            .pccs_url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
            .unwrap_or(PHALA_PCCS_URL);
        let collateral_client = CollateralClient::with_default_http(pccs_url)?;
        let verified_report = tokio::time::timeout(
            PCCS_TIMEOUT,
            collateral_client.fetch_and_verify(&provision.provider_quote),
        )
        .await
        .context("Timed out fetching sealing-key quote collateral")?
        .context("Failed to get quote collateral")?;
        validate_tcb(&verified_report)?;
        let sgx_report = verified_report
            .report
            .as_sgx()
            .context("Invalid sgx report")?;
        let sk = keys.open(&provision, &sgx_report.report_data)?;
        Ok(KeyProvision {
            sk,
            mr: sgx_report.mr_enclave,
        })
    }
}

/// The guest's ephemeral keys for one sealing-key request.
///
/// `report_data[..32]` carries the X25519 key, so a provider that predates
/// X-Wing still answers with a sealed box this guest can open.
/// `report_data[32..64]` binds the X-Wing key, which a current provider must
/// use: it refuses a request whose X-Wing key is missing or does not match.
struct SealingKeyRequestKeys {
    x25519_public: PublicKey,
    x25519_secret: StaticSecret,
    xwing: XWingKeyPair,
}

impl SealingKeyRequestKeys {
    fn generate() -> Self {
        let (x25519_public, x25519_secret) = generate_keypair();
        Self {
            x25519_public,
            x25519_secret,
            xwing: XWingKeyPair::generate(),
        }
    }

    fn report_data(&self) -> [u8; 64] {
        let mut report_data = [0u8; 64];
        report_data[..PUBLICKEYBYTES].copy_from_slice(self.x25519_public.as_bytes());
        report_data[32..].copy_from_slice(&public_key_binding(self.xwing.public_key()));
        report_data
    }

    /// Open the sealing key in `response`, whose SGX quote, already verified,
    /// carries `provider_report_data`.
    fn open(
        &self,
        response: &GetSealingKeyResponse,
        provider_report_data: &[u8; 64],
    ) -> Result<Zeroizing<[u8; 32]>> {
        if provider_report_data[..32] != sha256(&response.encrypted_key) {
            bail!("Invalid key hash");
        }
        let sealing_key = match response.kem.as_str() {
            KEM_XWING => {
                if provider_report_data[32..] != response_binding(&response.enc) {
                    bail!("key provider quote does not commit to the X-Wing response");
                }
                self.xwing
                    .open(&response.enc, &response.encrypted_key)
                    .ok()
                    .context("failed to open X-Wing sealed sealing key")?
            }
            // Only a provider predating X-Wing answers a request that binds an
            // X-Wing key this way; its quote names it by MRENCLAVE, and leaves
            // the upper half of its report data zero.
            "" => {
                if provider_report_data[32..] != [0u8; 32] {
                    bail!("key provider quote does not match a legacy sealed box");
                }
                warn!("key provider does not support X-Wing, using the legacy X25519 sealed box");
                open_sealed_box(
                    &response.encrypted_key,
                    &self.x25519_public,
                    &self.x25519_secret,
                )
                .map(Zeroizing::new)
                .ok()
                .context("Failed to open sealing key")?
            }
            kem => bail!("unsupported sealing key KEM: {kem}"),
        };
        sealing_key
            .as_slice()
            .try_into()
            .map(Zeroizing::new)
            .context("Invalid sealing key length")
    }
}

/// Whether the host does not implement the method at all: a VMM since 0.6
/// answers 404, and older ones 400 with the pRPC dispatcher's fixed
/// "Service not found" message.
fn is_unknown_method(err: &anyhow::Error) -> bool {
    err.chain()
        .find_map(|cause| cause.downcast_ref::<StatusError>())
        .is_some_and(|err| {
            err.status == 404
                || (err.status == 400
                    && err
                        .message
                        .as_deref()
                        .is_some_and(|message| message.starts_with("Service not found: ")))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    const SEALING_KEY: [u8; 32] = [0x5a; 32];

    /// A current provider's answer to `keys`, and its SGX report data.
    fn xwing_response(keys: &SealingKeyRequestKeys) -> (GetSealingKeyResponse, [u8; 64]) {
        let (enc, encrypted_key) =
            key_provider_client::sealing::seal(keys.xwing.public_key(), &SEALING_KEY).unwrap();
        let mut report_data = [0u8; 64];
        report_data[..32].copy_from_slice(&sha256(&encrypted_key));
        report_data[32..].copy_from_slice(&response_binding(&enc));
        let response = GetSealingKeyResponse {
            encrypted_key,
            provider_quote: Vec::new(),
            kem: KEM_XWING.into(),
            enc,
        };
        (response, report_data)
    }

    /// An old provider's answer to `keys`, and its SGX report data.
    fn legacy_response(keys: &SealingKeyRequestKeys) -> (GetSealingKeyResponse, [u8; 64]) {
        let encrypted_key = sodiumbox::seal(&SEALING_KEY, &keys.x25519_public);
        let mut report_data = [0u8; 64];
        report_data[..32].copy_from_slice(&sha256(&encrypted_key));
        // An old VMM or provider sends neither `kem` nor `enc`.
        let response = GetSealingKeyResponse {
            encrypted_key,
            ..Default::default()
        };
        (response, report_data)
    }

    #[test]
    fn report_data_binds_both_public_keys() {
        let keys = SealingKeyRequestKeys::generate();
        let report_data = keys.report_data();
        assert_eq!(&report_data[..32], keys.x25519_public.as_bytes());
        assert_eq!(
            report_data[32..],
            public_key_binding(keys.xwing.public_key())
        );
    }

    #[test]
    fn opens_an_xwing_sealed_key() {
        let keys = SealingKeyRequestKeys::generate();
        let (response, report_data) = xwing_response(&keys);
        assert_eq!(*keys.open(&response, &report_data).unwrap(), SEALING_KEY);
    }

    #[test]
    fn opens_a_legacy_sealed_box_from_an_old_provider() {
        let keys = SealingKeyRequestKeys::generate();
        let (response, report_data) = legacy_response(&keys);
        assert_eq!(*keys.open(&response, &report_data).unwrap(), SEALING_KEY);
    }

    #[test]
    fn refuses_a_legacy_sealed_box_whose_quote_commits_to_more() {
        let keys = SealingKeyRequestKeys::generate();
        for byte in [32, 63] {
            let (response, mut report_data) = legacy_response(&keys);
            report_data[byte] = 1;
            assert!(keys.open(&response, &report_data).is_err(), "byte {byte}");
        }
    }

    #[test]
    fn refuses_an_xwing_response_the_provider_quote_does_not_commit_to() {
        let keys = SealingKeyRequestKeys::generate();
        let (response, mut report_data) = xwing_response(&keys);
        report_data[32..].fill(0);
        assert!(keys.open(&response, &report_data).is_err());
    }

    #[test]
    fn refuses_an_unknown_kem() {
        let keys = SealingKeyRequestKeys::generate();
        let (mut response, report_data) = xwing_response(&keys);
        response.kem = "mlkem1024".into();
        assert!(keys.open(&response, &report_data).is_err());
    }

    /// A host API answering one request with `status` and a JSON `body`.
    fn host(status: u16, body: String) -> HostApi {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut chunk = [0; 4096];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                let read = stream.read(&mut chunk).unwrap();
                request.extend_from_slice(&chunk[..read]);
            }
            write!(
                stream,
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });
        HostApi::new(Some(url), None).on_platform(Platform::Dstack)
    }

    #[tokio::test]
    async fn only_an_answer_or_a_host_without_a_window_closes_the_env_window() {
        let unknown = r#"{"error":"Service not found: UpdateSealedEnv"}"#;
        for (status, body, closed) in [
            (200, "", true),
            // A VMM since 0.6, and one before, that does not know the method.
            (404, unknown, true),
            (400, unknown, true),
            // Anything else may leave the window open.
            (400, r#"{"error":"VM not found"}"#, false),
            (500, "{}", false),
        ] {
            let result = host(status, body.into())
                .update_sealed_env(b"env".to_vec())
                .await;
            assert_eq!(result.is_ok(), closed, "{status} {body}");
        }
        // No host listening at all.
        let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", gone.local_addr().unwrap());
        drop(gone);
        assert!(HostApi::new(Some(url.clone()), None)
            .on_platform(Platform::Dstack)
            .update_sealed_env(Vec::new())
            .await
            .is_err());
        // Off dstack there is no window to close, and no host is asked.
        HostApi::new(Some(url), None)
            .on_platform(Platform::Gcp)
            .update_sealed_env(Vec::new())
            .await
            .unwrap();
        // No host API configured means no window.
        HostApi::new(None, None)
            .on_platform(Platform::Dstack)
            .update_sealed_env(Vec::new())
            .await
            .unwrap();
    }
}
