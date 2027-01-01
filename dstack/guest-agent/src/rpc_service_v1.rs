// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! The `dstack.guest.v1` API surface.
//!
//! Two handlers, one per trust surface, mirroring the two unversioned ones:
//!
//! - [`V1RpcHandler`] on the internal socket at `/v1`, which hands out key
//!   material because only the application itself can reach that socket;
//! - [`ExternalV1RpcHandler`] on the external listener at `/prpc/v1`, which
//!   never does, because anyone who can route to the CVM can reach it.
//!
//! The unversioned handlers in [`crate::rpc_service`] keep serving `/` and
//! `/prpc` unchanged; a caller picks a surface by URL and nothing else.
//!
//! This handler shares every backend with the unversioned one -- the same
//! `AppState`, the same certificate client, the same platform attestation and
//! GPU attestor. What it does not share is key derivation and the
//! signature-chain claim, which are new in v1 and live in the `keys` submodule.
//!
//! v1 serves only what needs the TEE: deriving from the app root key, and
//! attesting. It has no `Sign` and no `Verify`, because a caller that can
//! reach this socket can get the private key from `GetKey` and do both
//! itself.

use std::path::Path;

use anyhow::{Context, Result};
use dstack_guest_agent_rpc::v1::{
    dstack_guest_server::{DstackGuestRpc, DstackGuestServer},
    worker_server::{WorkerRpc, WorkerServer},
    AttestGpuRequest, AttestGpuResponse, AttestRequest, AttestResponse, GetKeyRequest,
    GetKeyResponse, GetSecretRequest, GetSecretResponse, GpuEvidenceBundle, HealthRequest,
    HealthResponse, InfoRequest, InfoResponse, IssueCertRequest, IssueCertResponse, VersionRequest,
    VersionResponse,
};
use dstack_types::GPU_ATTESTATION_OUTPUT;
use fs_err as fs;
use ra_rpc::{CallContext, RpcCall};
use ra_tls::api_v1::{check_secret_length, derive_app_secret};
use tracing::warn;

use crate::rpc_service::{issue_cert_for_request, pad64, AppState, AttestationWire};

pub(crate) mod keys;

use keys::{Algorithm, AppKey};

/// The vendor every bundle this agent produces carries today.
const GPU_VENDOR: &str = "nvidia";

/// Format tag for evidence collected on demand, against a caller's nonce.
const GPU_FORMAT_ON_DEMAND: &str = "nvidia-nvattest-collect-evidence-json-v1";

/// Format tag for the record nvattest wrote at boot.
///
/// Distinct from [`GPU_FORMAT_ON_DEMAND`] because the two answer different
/// questions -- "is this device genuine right now" versus "what did the boot
/// look like" -- and a verifier for one does not appraise the other. Sharing a
/// tag would leave a consumer no way to tell them apart.
const GPU_FORMAT_BOOTTIME: &str = "nvidia-nvattest-boottime-json-v1";

/// Read the GPU attestation output saved during boot.
///
/// Returns the bytes exactly as they sit on disk. That exactness is the whole
/// contract: the only thing binding this evidence to the boot is sha256 over
/// precisely these bytes against the measured `gpu-attestation` event, so this
/// must never normalise, re-encode, or trim what it read.
///
/// `None` when no output is available (no GPU attached, or attestation
/// disabled).
fn read_gpu_attestation(path: &Path) -> Option<Vec<u8>> {
    match fs::read(path) {
        Ok(attestation) => Some(attestation),
        Err(err) => {
            if err.kind() != std::io::ErrorKind::NotFound {
                warn!("failed to read GPU attestation output: {err:?}");
            }
            None
        }
    }
}

/// GPU evidence to return alongside an attestation.
///
/// Opt-in, so a caller that does not care about GPUs neither pays the disk read
/// nor carries the payload. Returns the same bundle shape `AttestGpu` uses, so
/// a consumer needs one parser rather than two; absence is the empty list.
fn boottime_gpu_evidence(include: bool, path: &Path) -> Vec<GpuEvidenceBundle> {
    if !include {
        return Vec::new();
    }
    read_gpu_attestation(path)
        .map(|evidence| {
            vec![GpuEvidenceBundle {
                vendor: GPU_VENDOR.to_string(),
                format: GPU_FORMAT_BOOTTIME.to_string(),
                evidence,
            }]
        })
        .unwrap_or_default()
}

/// Build the v1 `Info` response.
///
/// Reads identity from the cache `AppState` decoded once; see
/// [`crate::rpc_service::AppIdentity`] for why this must not attest per call.
///
/// `hide_documents` applies the app's `public_tcbinfo` choice: with it set, the
/// three document fields come back empty and everything identifying the app
/// stays visible. Each hidden field is skipped rather than built and thrown
/// away, so the public listener does not clone an app-compose document per
/// anonymous call in order to discard it.
///
/// This is close to, but not the same as, the line the frozen `Worker.Info`
/// draws. That one blanks `tcb_info` and `vm_config` and always serves
/// `key_provider_info`; v1 blanks `key_provider_info` too, because it names the
/// component that holds the app's keys and an external caller has no need for
/// it. The frozen behaviour is unchanged on its own surface.
async fn info_response(state: &AppState, hide_documents: bool) -> Result<InfoResponse> {
    let identity = state.identity().await?;
    let document = |value: &dyn Fn() -> String| {
        if hide_documents {
            String::new()
        } else {
            value()
        }
    };
    Ok(InfoResponse {
        app_id: identity.app_id.clone(),
        app_name: state.config().app_compose.name.clone(),
        compose_hash: identity.compose_hash.clone(),
        app_compose: document(&|| state.config().app_compose.raw.clone()),
        instance_id: identity.instance_id.clone(),
        device_id: identity.device_id.clone(),
        os_image_hash: identity.os_image_hash.clone(),
        mr_aggregated: identity.mr_aggregated.clone(),
        vm_config: document(&|| state.vm_config().to_string()),
        key_provider_info: document(&|| identity.key_provider_info.clone()),
        cloud_vendor: state.cloud_vendor().to_string(),
        cloud_product: state.cloud_product().to_string(),
    })
}

/// The version both v1 services report.
fn version_response() -> VersionResponse {
    VersionResponse {
        version: crate::CARGO_PKG_VERSION.to_string(),
        rev: crate::GIT_REV.to_string(),
    }
}

pub struct V1RpcHandler {
    state: AppState,
}

impl V1RpcHandler {
    #[cfg(test)]
    pub(crate) fn new(state: AppState) -> Self {
        Self { state }
    }

    /// Derive the key named by `(domain, algorithm)` under the app root of
    /// `root_epoch`, together with its signature chain and that epoch.
    async fn derive(
        &self,
        domain: &str,
        algorithm: &str,
        root_epoch: Option<u32>,
        app_epoch: Option<u32>,
    ) -> Result<(AppKey, Vec<Vec<u8>>, u32, u32)> {
        let algorithm = Algorithm::parse(algorithm)?;
        let root = self.state.app_root(root_epoch, app_epoch).await?;
        let key = AppKey::derive(&root.key_seed, domain, algorithm)?;
        let chain = vec![key.claim_signature(&root.signing_key)?, root.kms_signature];
        Ok((key, chain, root.epoch, root.app_epoch))
    }
}

impl DstackGuestRpc for V1RpcHandler {
    async fn issue_cert(self, request: IssueCertRequest) -> Result<IssueCertResponse> {
        let issued = issue_cert_for_request(
            &self.state,
            crate::rpc_service::CertRequestFields {
                subject: request.subject,
                alt_names: request.alt_names,
                usage_ra_tls: request.usage_ra_tls,
                usage_server_auth: request.usage_server_auth,
                usage_client_auth: request.usage_client_auth,
                with_app_info: request.with_app_info,
                not_before: request.not_before,
                not_after: request.not_after,
            },
            AttestationWire::MsgpackV1,
        )
        .await?;
        Ok(IssueCertResponse {
            key: issued.key,
            certificate_chain: issued.certificate_chain,
        })
    }

    async fn get_key(self, request: GetKeyRequest) -> Result<GetKeyResponse> {
        let (key, signature_chain, root_epoch, app_epoch) = self
            .derive(
                &request.domain,
                &request.algorithm,
                request.root_epoch,
                request.app_epoch,
            )
            .await?;
        Ok(GetKeyResponse {
            key: key.secret(),
            public_key: key.public_key(),
            signature_chain,
            root_epoch,
            app_epoch,
        })
    }

    /// A symmetric secret: no public key, no claim, no chain.
    ///
    /// Refused unless the root has an app key seed; see `AppRoot::secret_seed`.
    async fn get_secret(self, request: GetSecretRequest) -> Result<GetSecretResponse> {
        // Before the root: a bad length is the caller's to fix (400) under any
        // root, and must not cost a KMS round trip for a historical epoch.
        check_secret_length(request.length)?;
        let root = self
            .state
            .app_root(request.root_epoch, request.app_epoch)
            .await?;
        let secret = derive_app_secret(root.secret_seed()?, &request.domain, request.length)?;
        Ok(GetSecretResponse {
            secret,
            root_epoch: root.epoch,
            app_epoch: root.app_epoch,
        })
    }

    async fn attest(self, request: AttestRequest) -> Result<AttestResponse> {
        let report_data = pad64(&request.report_data).context("report data is too long")?;
        let attestation = self
            .state
            .attest_cvm(report_data, AttestationWire::MsgpackV1)
            .await?;
        Ok(AttestResponse {
            attestation,
            boottime_gpu_evidence: boottime_gpu_evidence(
                request.include_boottime_gpu_evidence,
                Path::new(GPU_ATTESTATION_OUTPUT),
            ),
        })
    }

    async fn attest_gpu(self, request: AttestGpuRequest) -> Result<AttestGpuResponse> {
        let evidence = self
            .state
            .gpu_attestor()
            .attest(&request.nonce)
            .await
            .context("GPU attestation failed")?;
        Ok(AttestGpuResponse {
            bundles: vec![GpuEvidenceBundle {
                vendor: GPU_VENDOR.to_string(),
                format: GPU_FORMAT_ON_DEMAND.to_string(),
                evidence,
            }],
        })
    }

    /// Identity and configuration, never attestation.
    ///
    /// Ungated: the internal socket is reachable only by the application
    /// itself, so there is nobody to hide from. The external surface applies
    /// `public_tcbinfo`; see [`ExternalV1RpcHandler::info`].
    async fn info(self, _request: InfoRequest) -> Result<InfoResponse> {
        info_response(&self.state, false).await
    }

    async fn version(self, _request: VersionRequest) -> Result<VersionResponse> {
        Ok(version_response())
    }
}

impl RpcCall<AppState> for V1RpcHandler {
    type PrpcService = DstackGuestServer<Self>;

    fn construct(context: CallContext<'_, AppState>) -> Result<Self> {
        Ok(V1RpcHandler {
            state: context.state.clone(),
        })
    }
}

/// The v1 handler on the external listener.
///
/// Reachable by anyone who can route to the CVM, so it serves no key material
/// and lets no caller choose what gets signed or attested.
pub struct ExternalV1RpcHandler {
    state: AppState,
}

impl ExternalV1RpcHandler {
    #[cfg(test)]
    pub(crate) fn new(state: AppState) -> Self {
        Self { state }
    }
}

impl WorkerRpc for ExternalV1RpcHandler {
    async fn info(self, _request: InfoRequest) -> Result<InfoResponse> {
        let hide = !self.state.config().app_compose.public_tcbinfo;
        info_response(&self.state, hide).await
    }

    async fn version(self, _request: VersionRequest) -> Result<VersionResponse> {
        Ok(version_response())
    }

    async fn health(self, _request: HealthRequest) -> Result<HealthResponse> {
        // One lock and one clone. Everything that costs anything happens on the
        // agent's own timer in `health`, because this method is served on the
        // publicly reachable listener and is polled by every gateway node in
        // the cluster: any work done here is work an anonymous caller can ask
        // for at an arbitrary rate, multiplied by the operator's fleet size.
        let Some(monitor) = self.state.health() else {
            // The app did not opt in, so it registered as "do not poll me" and
            // no gateway asks. Anything that does ask gets the same answer the
            // gateway would have assumed.
            return Ok(HealthResponse {
                healthy: true,
                unhealthy: vec![],
                error: String::new(),
            });
        };
        // Deliberately infallible: see `HealthResponse.error`. The gateway
        // counts every failed poll alike, so a failure to see the app has to
        // come back as a verdict -- raised as an RPC error it would be lumped
        // in with an unreachable agent and the reason would never reach the
        // operator.
        let verdict = monitor.report();
        Ok(HealthResponse {
            healthy: verdict.healthy,
            unhealthy: verdict.unhealthy,
            error: verdict.error,
        })
    }
}

impl RpcCall<AppState> for ExternalV1RpcHandler {
    type PrpcService = WorkerServer<Self>;

    fn construct(context: CallContext<'_, AppState>) -> Result<Self> {
        Ok(ExternalV1RpcHandler {
            state: context.state.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc_service::get_info;
    use crate::rpc_service::tests::setup_test_state;
    use dstack_guest_agent_rpc::v0::dstack_guest_server::DstackGuestRpc as DstackGuestV0Rpc;
    use dstack_guest_agent_rpc::v0::GetKeyArgs;
    use k256::ecdsa::Signature as K256Signature;
    use std::io::Write as _;

    async fn state() -> (AppState, tempfile::NamedTempFile) {
        setup_test_state().await
    }

    fn get_key_request(domain: &str, algorithm: &str) -> GetKeyRequest {
        GetKeyRequest {
            domain: domain.to_string(),
            algorithm: algorithm.to_string(),
            root_epoch: None,
            app_epoch: None,
        }
    }

    #[tokio::test]
    async fn get_key_selects_the_root_epoch() {
        let (state, _guard) = state().await;
        let handler = || V1RpcHandler::new(state.clone());
        let request = |root_epoch| GetKeyRequest {
            root_epoch,
            ..get_key_request("storage-encryption", "secp256k1")
        };

        let current = handler().get_key(request(None)).await.unwrap();
        assert_eq!(current.root_epoch, 0);
        assert_eq!(current.app_epoch, 0);
        assert!(handler()
            .get_key(GetKeyRequest {
                app_epoch: Some(1),
                ..request(None)
            })
            .await
            .is_err());
        assert_eq!(
            handler().get_key(request(Some(0))).await.unwrap().key,
            current.key
        );
        assert!(handler().get_key(request(Some(1))).await.is_err());
    }

    fn get_secret_request(domain: &str, length: u32) -> GetSecretRequest {
        GetSecretRequest {
            domain: domain.to_string(),
            length,
            root_epoch: None,
            app_epoch: None,
        }
    }

    /// The fixture's keys come from a local key provider, so there is no app
    /// key seed: the root serves keys and must serve no secret. 501, so a
    /// caller can tell "this deployment cannot" from "this request is wrong".
    #[tokio::test]
    async fn get_secret_is_refused_without_an_app_key_seed() {
        let (state, _guard) = state().await;
        let handler = || V1RpcHandler::new(state.clone());
        assert!(handler()
            .get_key(get_key_request("storage-encryption", "secp256k1"))
            .await
            .is_ok());
        let err = handler()
            .get_secret(get_secret_request("storage-encryption", 32))
            .await
            .unwrap_err();
        assert_eq!(ra_rpc::code_of(&err), Some(501), "{err:#}");
        assert!(format!("{err:#}").contains("key format v2"), "{err:#}");
    }

    /// A seed that is not the 32 bytes the KMS sends is not trusted with
    /// secrets: a truncated one would make them guessable. Keys are still
    /// served, as they are from any seed.
    #[tokio::test]
    async fn get_secret_is_refused_for_a_seed_of_the_wrong_length() {
        for seed in [vec![0x5e; 1], vec![0x5e; 31], vec![0x5e; 33]] {
            let (state, _guard) = state().await;
            let state = state.with_app_key_seed(seed.clone());
            let handler = || V1RpcHandler::new(state.clone());
            assert!(handler()
                .get_key(get_key_request("storage-encryption", "secp256k1"))
                .await
                .is_ok());
            let err = handler()
                .get_secret(get_secret_request("storage-encryption", 32))
                .await
                .unwrap_err();
            assert_eq!(ra_rpc::code_of(&err), Some(501), "{err:#}");
            assert!(
                format!("{err:#}").contains(&format!("is {} bytes, not 32", seed.len())),
                "{err:#}"
            );
        }
    }

    /// The seed is the committed vectors' root, so this pins the handler to
    /// the vectors in `ra_tls::api_v1` and `docs/guest-api-v1.md`.
    #[tokio::test]
    async fn get_secret_derives_from_the_app_key_seed() {
        let (state, _guard) = state().await;
        let seed = hex::decode("1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b")
            .unwrap();
        let state = state.with_app_key_seed(seed);
        let handler = || V1RpcHandler::new(state.clone());

        let response = handler()
            .get_secret(get_secret_request("storage-encryption", 32))
            .await
            .unwrap();
        assert_eq!(
            hex::encode(&response.secret),
            "2ac0df1b075d893f10ce39795cfb67230716d7721e9b1f4302a14b3b981254af"
        );
        assert_eq!((response.root_epoch, response.app_epoch), (0, 0));

        let short = handler()
            .get_secret(get_secret_request("storage-encryption", 16))
            .await
            .unwrap();
        assert_eq!(
            hex::encode(&short.secret),
            "cd51e1aee9e86ce39634fc39757ba320"
        );

        // A secret is never the private half of a key of the same domain.
        for algorithm in ["secp256k1", "ed25519", "ml-dsa-65", "ml-dsa-87"] {
            let key = handler()
                .get_key(get_key_request("storage-encryption", algorithm))
                .await
                .unwrap();
            assert_ne!(key.key, response.secret, "{algorithm}");
        }
    }

    #[tokio::test]
    async fn get_secret_rejects_a_length_out_of_range() {
        let (state, _guard) = state().await;
        let state = state.with_app_key_seed(vec![0x5e; 32]);
        for length in [0, 15, 65] {
            let err = V1RpcHandler::new(state.clone())
                .get_secret(get_secret_request("storage-encryption", length))
                .await
                .unwrap_err();
            assert_eq!(ra_rpc::code_of(&err), None, "a bad length is a 400");
            assert!(format!("{err:#}").contains("between 16 and 64"), "{err:#}");
        }
    }

    /// A bad length is a 400 whatever the root. Without a seed it is not the
    /// 501 that tells a caller to give up, and with an epoch the agent does
    /// not have it is reported before any root is looked for.
    #[tokio::test]
    async fn get_secret_rejects_a_bad_length_before_it_looks_at_the_root() {
        let (state, _guard) = state().await;
        for (root_epoch, app_epoch) in [(None, None), (Some(9), None), (None, Some(9))] {
            let err = V1RpcHandler::new(state.clone())
                .get_secret(GetSecretRequest {
                    root_epoch,
                    app_epoch,
                    ..get_secret_request("storage-encryption", 15)
                })
                .await
                .unwrap_err();
            assert_eq!(ra_rpc::code_of(&err), None, "{err:#}");
            assert!(format!("{err:#}").contains("between 16 and 64"), "{err:#}");
        }
    }

    #[tokio::test]
    async fn get_secret_selects_the_epochs() {
        let (state, _guard) = state().await;
        let state = state.with_app_key_seed(vec![0x5e; 32]);
        let handler = || V1RpcHandler::new(state.clone());
        let request = |root_epoch, app_epoch| GetSecretRequest {
            root_epoch,
            app_epoch,
            ..get_secret_request("storage-encryption", 32)
        };

        let current = handler().get_secret(request(None, None)).await.unwrap();
        assert_eq!(
            handler()
                .get_secret(request(Some(0), Some(0)))
                .await
                .unwrap()
                .secret,
            current.secret
        );
        assert!(handler().get_secret(request(Some(1), None)).await.is_err());
        assert!(handler().get_secret(request(None, Some(1))).await.is_err());
    }

    /// Older epochs come from the KMS once and are then served from memory;
    /// the fixture has no KMS, so the cache is filled directly.
    #[tokio::test]
    async fn an_older_root_is_fetched_once_and_cached() {
        let (state, _guard) = state().await;
        let key = crate::rpc_service::tests::HISTORICAL_K256_KEY.to_vec();
        state
            .insert_historical_root(1, key.clone(), vec![], vec![0xab; 65])
            .await;
        let root = state.historical_root(1, 0).await.unwrap();
        assert_eq!(root.key_seed, key);
        assert_eq!(root.kms_signature, [0xab; 65]);
        // An uncached epoch needs the KMS, which a local key provider lacks.
        assert!(state.historical_root(2, 0).await.is_err());
        assert!(state.historical_root(1, 1).await.is_err());
    }

    /// The fixture's app root key is what `keys::tests` committed its vectors
    /// against. If the two drift, the vectors stop describing what this
    /// handler serves and every assertion built on them goes quiet.
    #[tokio::test]
    async fn the_fixture_root_key_matches_the_committed_vectors() {
        let (state, _guard) = state().await;
        assert_eq!(
            hex::encode(state.app_root_k256_key()),
            "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b"
        );
    }

    #[tokio::test]
    async fn get_key_returns_a_two_link_chain_for_every_algorithm() {
        for algorithm in ["secp256k1", "ed25519", "ml-dsa-65", "ml-dsa-87"] {
            let (state, _guard) = state().await;
            let key = V1RpcHandler::new(state)
                .get_key(get_key_request("storage-encryption", algorithm))
                .await
                .unwrap();

            assert_eq!(key.key.len(), 32);
            assert_eq!(key.signature_chain.len(), 2);
            // r || s || recovery id.
            assert_eq!(key.signature_chain[0].len(), 65);
        }
    }

    /// The chain's first link verifies under the app root key, over the claim
    /// a relying party rebuilds from `(domain, algorithm, public_key)`.
    #[tokio::test]
    async fn the_chain_claim_verifies_under_the_app_root_key() {
        use k256::ecdsa::{RecoveryId, SigningKey, VerifyingKey};
        use sha3::{Digest as _, Keccak256};

        let (state, _guard) = state().await;
        let key = V1RpcHandler::new(state.clone())
            .get_key(get_key_request("storage-encryption", "secp256k1"))
            .await
            .unwrap();

        let claim = ra_tls::api_v1::key_claim(
            keys::Algorithm::Secp256k1,
            "storage-encryption",
            &key.public_key,
        )
        .unwrap();
        let link = &key.signature_chain[0];
        let recovered = VerifyingKey::recover_from_digest(
            Keccak256::new_with_prefix(&claim),
            &K256Signature::from_slice(&link[..64]).unwrap(),
            RecoveryId::from_byte(link[64]).unwrap(),
        )
        .unwrap();

        let app_root = *SigningKey::from_slice(state.app_root_k256_key())
            .unwrap()
            .verifying_key();
        assert_eq!(recovered, app_root);
    }

    /// The public key in the response is the one the returned private key
    /// actually has. An app that signs locally with `key` must land on
    /// `public_key`, which is what the chain vouches for.
    #[tokio::test]
    async fn the_public_key_belongs_to_the_returned_private_key() {
        let (state, _guard) = state().await;

        let secp = V1RpcHandler::new(state.clone())
            .get_key(get_key_request("storage-encryption", "secp256k1"))
            .await
            .unwrap();
        let derived = k256::ecdsa::SigningKey::from_slice(&secp.key).unwrap();
        assert_eq!(
            derived.verifying_key().to_sec1_bytes().to_vec(),
            secp.public_key
        );

        let ed = V1RpcHandler::new(state)
            .get_key(get_key_request("storage-encryption", "ed25519"))
            .await
            .unwrap();
        let seed: [u8; 32] = ed.key.as_slice().try_into().unwrap();
        let derived = ed25519_dalek::SigningKey::from_bytes(&seed);
        assert_eq!(derived.verifying_key().to_bytes().to_vec(), ed.public_key);
    }

    /// An app expands the returned ML-DSA seed itself and signs with it; the
    /// signature must verify under the returned `public_key`.
    #[tokio::test]
    async fn an_ml_dsa_signature_from_the_returned_seed_verifies() {
        use aws_lc_rs::signature::{UnparsedPublicKey, ML_DSA_65, ML_DSA_87};

        let (state, _guard) = state().await;
        for (name, algorithm, verification) in [
            ("ml-dsa-65", keys::Algorithm::MlDsa65, &ML_DSA_65),
            ("ml-dsa-87", keys::Algorithm::MlDsa87, &ML_DSA_87),
        ] {
            let key = V1RpcHandler::new(state.clone())
                .get_key(get_key_request("storage-encryption", name))
                .await
                .unwrap();
            let seed: [u8; 32] = key.key.as_slice().try_into().unwrap();
            let key_pair = ra_tls::api_v1::ml_dsa_key_pair(algorithm, &seed).unwrap();
            let mut signature = vec![0u8; key_pair.algorithm().signature_len()];
            key_pair.sign(b"message", &mut signature).unwrap();
            UnparsedPublicKey::new(verification, &key.public_key)
                .verify(b"message", &signature)
                .unwrap();
        }
    }

    #[tokio::test]
    async fn rejects_an_empty_or_unknown_algorithm() {
        let (state, _guard) = state().await;
        for algorithm in [
            "",
            "k256",
            "rsa",
            "secp256k1_prehashed",
            "ml-dsa-44",
            "ML-DSA-65",
        ] {
            let result = V1RpcHandler::new(state.clone())
                .get_key(get_key_request("storage-encryption", algorithm))
                .await;
            assert!(result.is_err(), "v1 accepted algorithm {algorithm:?}");
        }
    }

    /// v1 keys are new key material. An app that reuses its v0 path as a v1
    /// domain gets a different key, and that is the migration contract, not a
    /// bug to paper over.
    #[tokio::test]
    async fn v1_keys_differ_from_the_unversioned_keys_for_the_same_name() {
        let (state, _guard) = state().await;
        let v1 = V1RpcHandler::new(state.clone())
            .get_key(get_key_request("storage-encryption", "secp256k1"))
            .await
            .unwrap();
        let v0 = crate::rpc_service::InternalRpcHandler::new(state)
            .get_key(GetKeyArgs {
                path: "storage-encryption".to_string(),
                purpose: "signing".to_string(),
                algorithm: "secp256k1".to_string(),
                ..Default::default()
            })
            .await
            .unwrap();

        assert_ne!(v1.key, v0.key);
        // The second link is the KMS's, produced outside the agent, so both
        // surfaces pass through the same bytes.
        assert_eq!(v1.signature_chain[1], v0.signature_chain[1]);
        assert_ne!(v1.signature_chain[0], v0.signature_chain[0]);
    }

    /// The unversioned handler is untouched by any of this: same fixture, same
    /// path, the v0.5.x answer.
    #[tokio::test]
    async fn the_unversioned_surface_still_serves_its_own_key() {
        let (state, _guard) = state().await;
        // v0 defaults an empty algorithm to secp256k1 and derives from the
        // path alone; v1 rejects the same request outright.
        let expected = ra_tls::kdf::derive_key(state.app_root_k256_key(), &[b"test"], 32).unwrap();
        let v0 = crate::rpc_service::InternalRpcHandler::new(state)
            .get_key(GetKeyArgs {
                path: "test".to_string(),
                purpose: "signing".to_string(),
                algorithm: String::new(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(v0.key, expected);
    }

    /// `Info` must not attest. Decoding identity costs a hardware quote and an
    /// RTMR replay under a global lock, and the v1 `Worker.Info` is served on
    /// the public listener -- so doing it per call hands any caller that can
    /// route to the CVM a way to monopolise the attestation path.
    ///
    /// One decoded `AppIdentity`, shared by pointer, is what says it is cached.
    #[tokio::test]
    async fn info_decodes_identity_at_most_once() {
        let (state, _guard) = state().await;

        let first = state.identity().await.unwrap();
        for _ in 0..8 {
            V1RpcHandler::new(state.clone())
                .info(InfoRequest {})
                .await
                .unwrap();
            ExternalV1RpcHandler::new(state.clone())
                .info(InfoRequest {})
                .await
                .unwrap();
        }
        let last = state.identity().await.unwrap();

        assert!(
            std::ptr::eq(first, last),
            "identity was decoded again; every Info call is generating a quote"
        );
    }

    /// v1 `Info` reports identity and configuration, and nothing that only an
    /// attestation should be trusted for.
    #[tokio::test]
    async fn info_reports_identity_and_configuration() {
        let (state, _guard) = state().await;
        let v1 = V1RpcHandler::new(state.clone())
            .info(InfoRequest {})
            .await
            .unwrap();
        let v0 = get_info(&state, false).await.unwrap();

        // The identity fields carry the same values the unversioned surface
        // reports; only the shape changed.
        assert_eq!(v1.app_id, v0.app_id);
        assert_eq!(v1.instance_id, v0.instance_id);
        assert_eq!(v1.device_id, v0.device_id);
        assert_eq!(v1.mr_aggregated, v0.mr_aggregated);
        assert_eq!(v1.os_image_hash, v0.os_image_hash);
        assert_eq!(v1.compose_hash, v0.compose_hash);
        assert_eq!(v1.app_name, v0.app_name);
        assert_eq!(v1.vm_config, v0.vm_config);
        assert_eq!(v1.key_provider_info, v0.key_provider_info);
        assert_eq!(v1.cloud_vendor, v0.cloud_vendor);
        assert_eq!(v1.cloud_product, v0.cloud_product);

        // The app-compose document is served directly rather than nested in a
        // JSON string, which is the one thing v0 could not do.
        assert_eq!(v1.app_compose, state.config().app_compose.raw);
    }

    /// GPU evidence rides on `Attest`, which is the only way to get it now,
    /// and it comes back in the same bundle shape `AttestGpu` uses.
    #[tokio::test]
    async fn attest_returns_boot_time_gpu_evidence_only_when_asked() {
        let mut output = tempfile::NamedTempFile::new().unwrap();
        let evidence = r#"{"result_code":0,"claims":[]}"#;
        output.write_all(evidence.as_bytes()).unwrap();
        output.flush().unwrap();

        let bundles = boottime_gpu_evidence(true, output.path());
        assert_eq!(bundles.len(), 1);
        assert_eq!(bundles[0].vendor, "nvidia");
        // The tag that separates the boot record from on-demand collection.
        assert_eq!(bundles[0].format, "nvidia-nvattest-boottime-json-v1");
        assert_ne!(bundles[0].format, GPU_FORMAT_ON_DEMAND);
        // Byte-exact: the event-log binding is sha256 over precisely these
        // bytes, so anything that reformats the JSON breaks verification.
        assert_eq!(bundles[0].evidence, evidence.as_bytes());

        assert!(boottime_gpu_evidence(false, output.path()).is_empty());
    }

    /// No GPU output is the empty list, not a bundle carrying nothing.
    #[tokio::test]
    async fn attest_returns_no_bundle_when_there_is_no_gpu_output() {
        let dir = tempfile::tempdir().unwrap();
        assert!(boottime_gpu_evidence(true, &dir.path().join("missing")).is_empty());
    }

    #[test]
    fn reads_gpu_attestation_output_verbatim() {
        let mut output = tempfile::NamedTempFile::new().unwrap();
        // Trailing newline and internal spacing included on purpose: this is
        // read byte for byte, never normalised.
        let attestation = "{\"result_code\": 0, \"claims\": []}\n";
        output.write_all(attestation.as_bytes()).unwrap();
        output.flush().unwrap();

        assert_eq!(
            read_gpu_attestation(output.path()).unwrap(),
            attestation.as_bytes()
        );
    }

    #[test]
    fn missing_gpu_attestation_output_reads_as_none() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read_gpu_attestation(&dir.path().join("missing")).is_none());
    }

    /// `Attest` is v1's only CVM attestation entry point, and the versioned
    /// attestation it returns carries the report data the caller asked for.
    #[tokio::test]
    async fn attest_reports_the_padded_report_data() {
        use ra_tls::attestation::VersionedAttestation;

        let (state, _guard) = state().await;
        let response = V1RpcHandler::new(state)
            .attest(AttestRequest {
                report_data: b"hello".to_vec(),
                include_boottime_gpu_evidence: false,
            })
            .await
            .unwrap();

        let report_data = VersionedAttestation::from_bytes(&response.attestation)
            .unwrap()
            .into_v1()
            .report_data()
            .unwrap();
        assert_eq!(&report_data[..5], b"hello");
        assert!(report_data[5..].iter().all(|b| *b == 0));
    }

    /// v1 `Attest` commits to the MessagePack V1 schema. The fixture platform
    /// produces the legacy SCALE form (as `RealPlatform` does for a TDX CVM with
    /// V1 runtime events), so this pins the re-encoding rather than a platform
    /// that already happened to emit V1.
    #[tokio::test]
    async fn attest_always_returns_msgpack() {
        use ra_tls::attestation::VersionedAttestation;

        let (state, _guard) = state().await;
        let legacy = state
            .attest_cvm([0u8; 64], AttestationWire::Legacy)
            .await
            .unwrap();
        assert_eq!(
            legacy.first(),
            Some(&0x00),
            "the fixture must exercise the legacy-to-V1 re-encoding"
        );

        let response = V1RpcHandler::new(state)
            .attest(AttestRequest {
                report_data: b"hello".to_vec(),
                include_boottime_gpu_evidence: false,
            })
            .await
            .unwrap();

        let first = *response.attestation.first().unwrap();
        assert!(
            matches!(first, 0x80..=0x8f | 0xde | 0xdf),
            "expected a MessagePack map, got first byte {first:#04x}"
        );
        let attestation = VersionedAttestation::from_bytes(&response.attestation).unwrap();
        let VersionedAttestation::V1 { attestation } = attestation else {
            panic!("v1 Attest must return the V1 schema");
        };
        assert_eq!(&attestation.report_data().unwrap()[..5], b"hello");
        assert!(attestation.platform.tdx_quote().is_some());
    }

    /// End to end: the exact bytes v1 `Attest` hands out, encoded through
    /// `AttestationWire::MsgpackV1`, pass full attestation verification -- the
    /// DCAP quote, the RTMR3 replay and the report data -- and verify to the
    /// same identity as the frozen v0 `Attest` output in the legacy form.
    ///
    /// The test platform patches the requested report data into the fixture
    /// quote, which breaks its signature for any other value. Asking for the
    /// fixture's own report data leaves the captured quote intact.
    ///
    /// Like the `dstack-verifier` fixture tests, this fetches DCAP collateral
    /// from the default PCCS, so it needs network access.
    #[tokio::test]
    async fn attest_output_passes_attestation_verification() {
        use crate::rpc_service::InternalRpcHandler;
        use dstack_guest_agent_rpc::v0::{dstack_guest_server::DstackGuestRpc as _, RawQuoteArgs};
        use ra_tls::attestation::{AttestationVerifier, VersionedAttestation};

        let report_data =
            VersionedAttestation::from_bytes(include_bytes!("../fixtures/attestation.bin"))
                .unwrap()
                .into_v1()
                .report_data()
                .unwrap();
        let verifier = AttestationVerifier::new_prod(None).unwrap();

        let (state, _guard) = state().await;
        let v1 = V1RpcHandler::new(state.clone())
            .attest(AttestRequest {
                report_data: report_data.to_vec(),
                include_boottime_gpu_evidence: false,
            })
            .await
            .unwrap()
            .attestation;
        let v0 = InternalRpcHandler::new(state)
            .attest(RawQuoteArgs {
                report_data: report_data.to_vec(),
            })
            .await
            .unwrap()
            .attestation;

        let mut identities = Vec::new();
        for (surface, bytes, expect_v1) in [("v1", &v1, true), ("v0", &v0, false)] {
            let attestation = VersionedAttestation::from_bytes(bytes).unwrap();
            assert_eq!(
                matches!(attestation, VersionedAttestation::V1 { .. }),
                expect_v1,
                "{surface} Attest returned the wrong wire form"
            );
            let verified = attestation
                .into_v1()
                .verify(&verifier)
                .await
                .unwrap_or_else(|err| panic!("{surface} Attest output must verify: {err:#}"));
            assert_eq!(verified.report_data, report_data, "{surface}");
            let app = verified.decode_app_info(false).unwrap();
            identities.push((
                app.app_id,
                app.compose_hash,
                app.instance_id,
                app.mr_aggregated,
                app.os_image_hash,
            ));
        }
        assert_eq!(
            identities[0], identities[1],
            "v1 and v0 Attest verified to different identities"
        );

        // Control: any other report data is patched into the quote body the
        // signature covers, so the same path must now reject it. Without this
        // the test cannot tell a verification that ran from one that did not.
        let mut other = report_data;
        other[0] ^= 1;
        let (forge_state, _forge_guard) = setup_test_state().await;
        let forged = V1RpcHandler::new(forge_state)
            .attest(AttestRequest {
                report_data: other.to_vec(),
                include_boottime_gpu_evidence: false,
            })
            .await
            .unwrap()
            .attestation;
        assert!(
            VersionedAttestation::from_bytes(&forged)
                .unwrap()
                .into_v1()
                .verify(&verifier)
                .await
                .is_err(),
            "a quote whose report data no longer matches its signature must not verify"
        );
    }

    #[tokio::test]
    async fn rejects_report_data_longer_than_64_bytes() {
        let (state, _guard) = state().await;
        let err = V1RpcHandler::new(state)
            .attest(AttestRequest {
                report_data: vec![0; 65],
                include_boottime_gpu_evidence: false,
            })
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("too long"), "{err}");
    }

    #[tokio::test]
    async fn version_answers() {
        let (state, _guard) = state().await;
        let response = V1RpcHandler::new(state)
            .version(VersionRequest {})
            .await
            .unwrap();
        assert!(!response.version.is_empty());
    }

    /// The external surface honours the app's `public_tcbinfo` choice; the
    /// internal one has nobody to hide from.
    #[tokio::test]
    async fn the_external_surface_hides_documents_unless_the_app_opted_in() {
        let (state, _guard) = state().await;
        assert!(
            !state.config().app_compose.public_tcbinfo,
            "the fixture must default to private for this test to mean anything"
        );

        let external = ExternalV1RpcHandler::new(state.clone())
            .info(InfoRequest {})
            .await
            .unwrap();
        assert_eq!(external.app_compose, "");
        assert_eq!(external.vm_config, "");
        assert_eq!(external.key_provider_info, "");

        // Identity and the measurement hashes stay visible, which is the line
        // the unversioned `Worker.Info` drew too.
        let internal = V1RpcHandler::new(state).info(InfoRequest {}).await.unwrap();
        assert_eq!(external.app_id, internal.app_id);
        assert_eq!(external.instance_id, internal.instance_id);
        assert_eq!(external.compose_hash, internal.compose_hash);
        assert_eq!(external.os_image_hash, internal.os_image_hash);
        assert_eq!(external.mr_aggregated, internal.mr_aggregated);
    }

    /// An app that opted in gets the full response on the external surface.
    #[tokio::test]
    async fn the_external_surface_serves_documents_when_the_app_opted_in() {
        let (state, _guard) =
            crate::rpc_service::tests::setup_test_state_with_public_tcbinfo().await;
        let external = ExternalV1RpcHandler::new(state.clone())
            .info(InfoRequest {})
            .await
            .unwrap();
        assert_eq!(external.app_compose, state.config().app_compose.raw);
    }

    /// An app that never opted into health gating is never polled, and anything
    /// that asks anyway gets the answer the gateway would have assumed.
    #[tokio::test]
    async fn health_fails_open_for_an_app_that_did_not_opt_in() {
        let (state, _guard) = state().await;
        let response = ExternalV1RpcHandler::new(state)
            .health(HealthRequest {})
            .await
            .unwrap();
        assert!(response.healthy);
        assert!(response.unhealthy.is_empty());
        assert!(response.error.is_empty());
    }

    /// Route-level check without a live socket: the two generated dispatchers
    /// own disjoint method tables, which is what makes mounting one at `/` and
    /// the other at `/v1` a version selector rather than a name collision.
    #[test]
    fn the_two_surfaces_expose_different_method_sets() {
        // Both packages call the service `DstackGuest` now, so the module path
        // is what disambiguates them -- which is the point of the v0/v1 split.
        use dstack_guest_agent_rpc::v0::dstack_guest_server::DstackGuestServer as V0Server;
        use dstack_guest_agent_rpc::v1::dstack_guest_server::DstackGuestServer as V1Server;

        let v0 = V0Server::<crate::rpc_service::InternalRpcHandler>::supported_methods();
        let v1 = V1Server::<V1RpcHandler>::supported_methods();

        assert_eq!(
            v1,
            &[
                "IssueCert",
                "GetKey",
                "GetSecret",
                "Attest",
                "AttestGpu",
                "Info",
                "Version"
            ],
            "the v1 surface changed"
        );

        // The unversioned surface is closed at exactly v0.5.11.
        assert_eq!(
            v0,
            &[
                "GetTlsKey",
                "GetKey",
                "GetQuote",
                "Attest",
                "EmitEvent",
                "Info",
                "Sign",
                "Verify",
                "Version"
            ],
            "the unversioned surface is frozen at the v0.5.11 method set"
        );

        // Everything v1 deliberately does not serve. `Sign` and `Verify` are
        // pure computation over a key the caller can already fetch, `GetQuote`
        // is the TDX-only channel `Attest` subsumes, and RTMR3 is
        // system-owned. All four stay on the frozen surface.
        for dropped in ["Sign", "Verify", "GetQuote", "EmitEvent"] {
            assert!(!v1.contains(&dropped), "v1 must not serve {dropped}");
        }

        // v0 keeps the old name for what v1 calls `IssueCert`.
        assert!(!v1.contains(&"GetTlsKey"));

        // Never-released `next` additions that now live only in v1, or nowhere.
        assert!(!v0.contains(&"AttestGpu"));
        assert!(v1.contains(&"AttestGpu"));
        assert!(!v0.contains(&"GpuInfo") && !v1.contains(&"GpuInfo"));
    }

    /// The external pair, checked the same way.
    #[test]
    fn the_two_external_surfaces_expose_different_method_sets() {
        use dstack_guest_agent_rpc::v0::worker_server::WorkerServer as WorkerV0Server;
        use dstack_guest_agent_rpc::v1::worker_server::WorkerServer as WorkerV1Server;

        let v0 = WorkerV0Server::<crate::rpc_service::ExternalRpcHandler>::supported_methods();
        let v1 = WorkerV1Server::<ExternalV1RpcHandler>::supported_methods();

        // Closed at v0.5.11, where `GetAttestationForAppKey` is now a failing
        // stub. `Health` is post-0.5.11 and never released, so it lives only on
        // v1. A v1 app attests its own key through `/v1/Attest`.
        assert_eq!(
            v0,
            &["Info", "Version", "GetAttestationForAppKey"],
            "the unversioned external surface is frozen at the v0.5.11 method set"
        );
        assert_eq!(v1, &["Info", "Version", "Health"]);
    }

    /// `IssueCert` must reject an inverted validity window, and must do it
    /// before generating a key or calling the KMS.
    ///
    /// The check lives in the shared `issue_cert_for_request`, which the frozen
    /// `GetTlsKey` also calls, so nothing here would fail if the v1 handler
    /// stopped routing through it -- which is exactly why the assertion is made
    /// against the v1 handler rather than against the validator alone.
    #[tokio::test]
    async fn issue_cert_rejects_an_inverted_validity_window() {
        let (state, _guard) = state().await;
        let err = V1RpcHandler::new(state)
            .issue_cert(IssueCertRequest {
                subject: "example".to_string(),
                not_before: Some(2_000),
                not_after: Some(1_000),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("not_before must be earlier than not_after"),
            "{err}"
        );
    }

    /// `IssueCert` commits to MessagePack as `Attest` does: the attestation
    /// goes into the CSR as V1, and the signer embeds it in the certificate in
    /// the form it received. The fixture platform produces the legacy form, so
    /// this pins the re-encoding (see
    /// `rpc_service::tests::v0_get_tls_key_keeps_the_legacy_wire_format`).
    #[tokio::test]
    async fn issue_cert_embeds_a_msgpack_attestation() {
        use crate::rpc_service::tests::embedded_attestation;
        use ra_tls::attestation::VersionedAttestation;

        let (state, _guard) = state().await;
        let issued = V1RpcHandler::new(state)
            .issue_cert(IssueCertRequest {
                subject: "example".to_string(),
                usage_ra_tls: true,
                ..Default::default()
            })
            .await
            .unwrap();
        let attestation = embedded_attestation(&issued.certificate_chain[0]);
        assert!(
            matches!(attestation, VersionedAttestation::V1 { .. }),
            "v1 IssueCert must embed the V1 schema"
        );
    }

    /// `AttestGpu` routes through the attestor, which validates the nonce
    /// length before it touches a device. Pinned through the handler so a
    /// future refactor cannot answer without asking the attestor at all.
    ///
    /// Formatted with `{:#}`, because the handler adds a context line and the
    /// reason sits under it. That is also how the caller reads it: `ra_rpc`
    /// encodes an error as `format!("{error:#}")`, so asserting on the flat
    /// `to_string()` would test something no client ever sees.
    #[tokio::test]
    async fn attest_gpu_rejects_a_wrong_length_nonce() {
        let (state, _guard) = state().await;
        let err = V1RpcHandler::new(state)
            .attest_gpu(AttestGpuRequest {
                nonce: vec![0u8; 16],
            })
            .await
            .unwrap_err();
        assert_eq!(
            ra_rpc::code_of(&err),
            None,
            "a malformed nonce is the caller's fault, so it keeps the default 400"
        );
        let err = format!("{err:#}");
        assert!(err.contains("exactly 32 bytes"), "{err}");
    }

    /// An image that ships no nvattest must not answer like a malformed
    /// request: the call is well-formed and no other call would succeed, so
    /// the caller has to be able to tell "stop" from "try something else".
    ///
    /// Asserted through the handler because that is where `.context(..)` wraps
    /// the attestor's error. `code_of` walks the whole chain for exactly this
    /// reason -- a context layer that buried the code would silently put the
    /// answer back to 400, and the message would still read correctly.
    #[tokio::test]
    async fn attest_gpu_reports_an_image_without_gpu_support_as_not_implemented() {
        let (state, _guard) = state().await;
        let err = V1RpcHandler::new(state)
            .attest_gpu(AttestGpuRequest {
                nonce: vec![0u8; 32],
            })
            .await
            .unwrap_err();
        assert_eq!(ra_rpc::code_of(&err), Some(501), "{err:#}");
    }

    /// The on-demand format tag, pinned like its boot-time counterpart.
    ///
    /// A consumer selects its verifier on `(vendor, format)`, so these two
    /// strings are wire contract: the boot-time tag is already pinned by
    /// `attest_returns_boot_time_gpu_evidence_only_when_asked`, and this is the
    /// other half. Collecting real evidence needs a GPU, so the tags -- not a
    /// live bundle -- are what a test can hold still.
    #[test]
    fn the_on_demand_gpu_format_tag_is_the_specified_one() {
        assert_eq!(GPU_VENDOR, "nvidia");
        assert_eq!(
            GPU_FORMAT_ON_DEMAND,
            "nvidia-nvattest-collect-evidence-json-v1"
        );
        assert_ne!(GPU_FORMAT_ON_DEMAND, GPU_FORMAT_BOOTTIME);
    }
}
