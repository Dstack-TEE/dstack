// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! Client for the `dstack.guest.v1` guest-agent surface.
//!
//! A transport mirror of the seven methods the agent serves at `/v1`, and nothing
//! more. There is no `sign` and no `verify` here because v1 has neither: any
//! caller that can reach this socket can ask [`DstackClientV1::get_key`] for the
//! private key and do both itself, so an RPC for it would add a round trip and
//! an entry point without adding a capability.
//!
//! Verifying a signature chain is likewise not this SDK's job. It needs no
//! client and no connection; `docs/guest-api-v1.md` specifies the rules
//! normatively, down to the trust anchor.

use anyhow::{Context, Result};
use hex::encode as hex_encode;
use serde::{de::DeserializeOwned, Serialize};
use serde_json::json;
use std::time::Duration;

pub use dstack_sdk_types::dstack_v1::*;

use crate::dstack_client_v0::{get_endpoint, http_post, timed, unix_post, BaseClient, ClientKind};

/// Client for the v1 guest-agent surface. **This is the default client**, and
/// what the unsuffixed [`crate::DstackClient`] names.
///
/// **v1 keys are not v0 keys.** Deriving under the same name here as on
/// [`crate::dstack_client_v0::DstackClientV0`] returns different key material, by
/// design: the v0 KDF ignored the algorithm, so one secret served both curves.
/// There is no compatibility mode. An application holding assets under a v0 key
/// migrates them deliberately -- see `docs/guest-api-v1.md`.
pub struct DstackClientV1 {
    base_url: String,
    endpoint: String,
    client: ClientKind,
    /// Upper bound for one request; `None` (the default) waits indefinitely.
    timeout: Option<Duration>,
}

impl BaseClient for DstackClientV1 {}

impl DstackClientV1 {
    pub fn new(endpoint: Option<&str>) -> Self {
        let endpoint = get_endpoint(endpoint);
        let (base_url, client) = match endpoint {
            ref e if e.starts_with("http://") || e.starts_with("https://") => {
                (e.to_string(), ClientKind::Http)
            }
            _ => ("http://localhost".to_string(), ClientKind::Unix),
        };

        DstackClientV1 {
            base_url,
            endpoint,
            client,
            timeout: None,
        }
    }

    /// Bound every request made by this client to `timeout`.
    ///
    /// Off by default, so existing callers keep their behaviour. The limit
    /// covers the whole call, including connecting to the Unix socket, so pick
    /// one that fits the slowest method you use (`AttestGpu`, `GetKey`).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Send to `/v1/<method>`.
    ///
    /// The version prefix lives here rather than at each call site so no method
    /// can be added against the wrong surface by copying a neighbour.
    async fn send_rpc_request<S: Serialize, D: DeserializeOwned>(
        &self,
        method: &str,
        payload: &S,
    ) -> Result<D> {
        let path = format!("/v1/{method}");
        let body = timed(self.timeout, &path, async {
            match &self.client {
                ClientKind::Http => http_post(&self.base_url, &path, payload).await,
                ClientKind::Unix => unix_post(&self.endpoint, &path, payload).await,
            }
        })
        .await?;
        serde_json::from_slice(&body).context("failed to parse the response")
    }

    /// Issue a certificate for this application.
    ///
    /// The agent builds a CSR, signs it with the certificate's own key, and
    /// relays it to the KMS. The private key comes back with the chain and is
    /// freshly generated per call -- it is not derived from the app identity,
    /// and two identical requests produce two unrelated keys. [`Self::get_key`]
    /// is the method that derives a stable, attestable key.
    pub async fn issue_cert(&self, config: IssueCertConfig) -> Result<IssueCertResponse> {
        let response = self.send_rpc_request("IssueCert", &config).await?;
        Ok(serde_json::from_value::<IssueCertResponse>(response)?)
    }

    /// Derive an application key from `(domain, algorithm)`, by default under
    /// this CVM's current key epochs. See [`GetKeyConfig`].
    pub async fn get_key(&self, config: GetKeyConfig) -> Result<GetKeyResponse> {
        if config.algorithm.is_empty() {
            anyhow::bail!(
                "algorithm is required, use `secp256k1`, `ed25519`, `ml-dsa-65` or `ml-dsa-87`"
            )
        }
        let (root_epoch, app_epoch) = (config.root_epoch, config.app_epoch);
        let response: serde_json::Value = self.send_rpc_request("GetKey", &config).await?;
        // An agent older than the epoch fields ignores the selectors and omits them.
        let omitted =
            |requested: Option<u32>, field| requested.is_some() && response.get(field).is_none();
        if omitted(root_epoch, "root_epoch") || omitted(app_epoch, "app_epoch") {
            anyhow::bail!("GetKey returned different epochs than requested");
        }
        let response = serde_json::from_value::<GetKeyResponse>(response)?;
        if root_epoch.is_some_and(|epoch| epoch != response.root_epoch)
            || app_epoch.is_some_and(|epoch| epoch != response.app_epoch)
        {
            anyhow::bail!("GetKey returned different epochs than requested");
        }
        Ok(response)
    }

    /// Derive a symmetric secret from `(domain, length)`, by default under this
    /// CVM's current key epochs. See [`GetSecretConfig`].
    ///
    /// Use this, not [`Self::get_key`], for material that must stay secret: it
    /// has no public key and no signature chain to publish by accident.
    ///
    /// The agent serves secrets only under a KMS root epoch of key format v2.
    /// Under any other root the call fails with `HTTP 501`, and retrying does
    /// not help. An agent that predates the method answers `HTTP 404`,
    /// `Service not found: GetSecret`.
    pub async fn get_secret(&self, config: GetSecretConfig) -> Result<GetSecretResponse> {
        if !(16..=64).contains(&config.length) {
            anyhow::bail!(
                "length must be between 16 and 64 bytes, got {}",
                config.length
            )
        }
        let (length, root_epoch, app_epoch) = (config.length, config.root_epoch, config.app_epoch);
        let response: serde_json::Value = self.send_rpc_request("GetSecret", &config).await?;
        // Unlike GetKey, there is no agent that serves GetSecret and omits the
        // epochs: both are always on the wire, zero included. Without them a
        // caller cannot store which epochs the secret belongs to.
        for field in ["root_epoch", "app_epoch"] {
            if matches!(response.get(field), None | Some(serde_json::Value::Null)) {
                anyhow::bail!("GetSecret response names no {field}");
            }
        }
        let response = serde_json::from_value::<GetSecretResponse>(response)
            .context("malformed GetSecret response")?;
        if root_epoch.is_some_and(|epoch| epoch != response.root_epoch)
            || app_epoch.is_some_and(|epoch| epoch != response.app_epoch)
        {
            anyhow::bail!("GetSecret returned different epochs than requested");
        }
        if response.secret.len() != length as usize {
            anyhow::bail!("GetSecret returned a secret of the wrong length");
        }
        Ok(response)
    }

    /// Produce a versioned attestation over `report_data`.
    ///
    /// v1's only CVM attestation entry point: the attestation already carries
    /// the TDX quote and event log, and unlike v0's `GetQuote` it answers on
    /// every supported platform.
    pub async fn attest(
        &self,
        report_data: Vec<u8>,
        include_boottime_gpu_evidence: bool,
    ) -> Result<AttestResponse> {
        if report_data.is_empty() || report_data.len() > 64 {
            anyhow::bail!("report data must be 1 to 64 bytes")
        }
        let config = AttestConfig::builder()
            .report_data(report_data)
            .include_boottime_gpu_evidence(include_boottime_gpu_evidence)
            .build();
        let response = self.send_rpc_request("Attest", &config).await?;
        Ok(serde_json::from_value::<AttestResponse>(response)?)
    }

    /// Collect GPU evidence now, against a caller-chosen 32-byte nonce.
    ///
    /// Returns vendor-native evidence rather than a verdict: select a verifier
    /// by vendor and format, then check the signature, certificate chain,
    /// measurements and the nonce embedded in the evidence.
    pub async fn attest_gpu(&self, nonce: Vec<u8>) -> Result<AttestGpuResponse> {
        // SPDM fixes the evidence nonce at 32 bytes and the agent passes it
        // through verbatim, so a shorter one is a caller bug worth catching
        // before the round trip.
        if nonce.len() != 32 {
            anyhow::bail!("nonce must be exactly 32 bytes")
        }
        let data = json!({ "nonce": hex_encode(nonce) });
        let response = self.send_rpc_request("AttestGpu", &data).await?;
        Ok(serde_json::from_value::<AttestGpuResponse>(response)?)
    }

    /// Return this application's identity and configuration.
    ///
    /// Identity and configuration only. Nothing here is attestation, and
    /// nothing here should be trusted on its own -- it arrives over a local
    /// socket with no quote behind it. Use [`Self::attest`] for evidence.
    pub async fn info(&self) -> Result<InfoResponse> {
        let response = self.send_rpc_request("Info", &json!({})).await?;
        Ok(serde_json::from_value::<InfoResponse>(response)?)
    }

    /// Return the guest agent version.
    ///
    /// Also the cheapest probe for whether an agent serves v1 at all: it takes
    /// no arguments and touches nothing.
    pub async fn version(&self) -> Result<VersionResponse> {
        let response = self.send_rpc_request("Version", &json!({})).await?;
        serde_json::from_value::<VersionResponse>(response).context("failed to decode the response")
    }
}

/// The recommended client.
///
/// Names the v1 surface. This alias flipped in 0.6.0: it used to mean the v0
/// client, and code that was calling v0 methods through it stops compiling
/// rather than silently deriving different key material -- the v1 signatures
/// differ, and `get_key` requires an explicit `algorithm`. To stay on the
/// frozen surface, name [`crate::dstack_client_v0::DstackClientV0`] explicitly.
pub type DstackClient = DstackClientV1;
