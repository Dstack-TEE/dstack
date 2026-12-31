#![allow(async_fn_in_trait)]

// SPDX-FileCopyrightText: © 2024-2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use std::{fmt::Display, net::SocketAddr, path::PathBuf, sync::Arc};

use anyhow::Result;
use prpc::{codec::encode_message_to_vec, server::Service as PrpcService};
use ra_tls::{attestation::AttestationVerifier, traits::CertExt};
use tracing::{error, info};
use x509_parser::prelude::{FromDer, X509Certificate};

pub use ra_tls::attestation::{Attestation, VerifiedAttestation};

#[cfg(feature = "rocket")]
pub mod ratls_client_verifier;

#[cfg(feature = "rocket")]
pub mod rocket_helper;

#[cfg(feature = "client")]
pub mod client;

#[cfg(feature = "openapi")]
pub mod openapi;

/// Installs aws-lc-rs as the process-wide rustls provider so TLS built from the
/// default negotiates the hybrid post-quantum `X25519MLKEM768` group.
#[cfg(any(feature = "rocket", feature = "client"))]
pub fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnixPeerCred {
    /// Peer process ID (platform-independent representation)
    pub pid: u64,
    /// Peer user ID
    pub uid: u64,
    /// Peer group ID
    pub gid: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteEndpoint {
    Tcp(SocketAddr),
    Quic(SocketAddr),
    /// Unix domain socket endpoint.
    ///
    /// When available, `peer` can carry SO_PEERCRED (pid/uid/gid) of the caller.
    Unix {
        path: PathBuf,
        peer: Option<UnixPeerCred>,
    },
    Vsock {
        cid: u32,
        port: u32,
    },
    Other(String),
}

/// RA-TLS client-certificate attestation verified on demand.
///
/// Quote verification talks to PCCS/KDS, so handlers that do not read the
/// client quote leave this unverified. Successful verification is cached for the
/// lifetime of the request; failures are not cached.
#[derive(Clone, Default)]
pub struct ClientAttestation(Arc<ClientAttestationInner>);

#[derive(Default)]
struct ClientAttestationInner {
    source: Option<PendingCert>,
    verified: tokio::sync::OnceCell<Option<VerifiedAttestation>>,
}

struct PendingCert {
    cert_der: Vec<u8>,
    pubkey: Vec<u8>,
    verifier: Arc<AttestationVerifier>,
}

impl ClientAttestation {
    pub fn new(cert_der: Vec<u8>, pubkey: Vec<u8>, verifier: Arc<AttestationVerifier>) -> Self {
        Self(Arc::new(ClientAttestationInner {
            source: Some(PendingCert {
                cert_der,
                pubkey,
                verifier,
            }),
            verified: Default::default(),
        }))
    }

    pub fn from_verified(verified: VerifiedAttestation) -> Self {
        Self(Arc::new(ClientAttestationInner {
            source: None,
            verified: tokio::sync::OnceCell::new_with(Some(Some(verified))),
        }))
    }

    /// Decode and verify the client certificate's attestation on first call,
    /// caching a successful result for the lifetime of this request.
    pub async fn resolve(&self) -> Result<Option<&VerifiedAttestation>> {
        let inner = &self.0;
        let verified = inner
            .verified
            .get_or_try_init(|| async {
                let Some(source) = &inner.source else {
                    return Ok(None);
                };
                let Some(attestation) =
                    ra_tls::attestation::from_der(&source.cert_der).map_err(|err| {
                        classify_quote_error(anyhow::Error::new(
                            ra_tls::attestation::QuoteVerdict::new(err),
                        ))
                    })?
                else {
                    return Ok(None);
                };
                let verified = attestation
                    .into_v1()
                    .verify_with_ra_pubkey(&source.pubkey, &source.verifier)
                    .await
                    .map_err(classify_quote_error)?;
                Ok::<_, anyhow::Error>(Some(verified))
            })
            .await?;
        Ok(verified.as_ref())
    }
}

#[derive(Clone, bon::Builder)]
pub struct CallContext<'a, State> {
    pub state: &'a State,
    #[builder(default)]
    pub attestation: ClientAttestation,
    pub remote_endpoint: Option<RemoteEndpoint>,
    pub client_cert: Option<ClientCert>,
}

/// DER of the TLS client certificate. Extensions are parsed on demand and are
/// only as trustworthy as the issuer check of the listener that accepted it.
#[derive(Clone)]
pub struct ClientCert(Vec<u8>);

impl ClientCert {
    pub fn new(der: Vec<u8>) -> Self {
        Self(der)
    }
}

impl CertExt for ClientCert {
    fn get_extension_der(&self, oid: &[u64]) -> Result<Option<Vec<u8>>> {
        let (_, cert) = X509Certificate::from_der(&self.0)?;
        cert.get_extension_der(oid)
    }
}

/// An RPC error carrying a status code, so a failure can be reported as
/// something more specific than a generic bad request.
///
/// `Display` and `source` delegate to the inner error, so attaching a code
/// leaves the rendered error message byte-for-byte unchanged.
#[derive(Debug)]
pub struct CodedError {
    code: u16,
    inner: anyhow::Error,
}

impl CodedError {
    pub fn code(&self) -> u16 {
        self.code
    }
}

impl Display for CodedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Display::fmt(&self.inner, f)
    }
}

impl std::error::Error for CodedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.inner.source()
    }
}

/// Attach a status code to an error.
pub trait ErrorExt {
    fn with_code(self, code: u16) -> anyhow::Error;
}

impl<E: Into<anyhow::Error>> ErrorExt for E {
    fn with_code(self, code: u16) -> anyhow::Error {
        anyhow::Error::new(CodedError {
            code,
            inner: self.into(),
        })
    }
}

/// Attach a status code to the error of a `Result`.
pub trait ResultExt<T> {
    fn with_code(self, code: u16) -> Result<T>;
}

impl<T, E: Into<anyhow::Error>> ResultExt<T> for std::result::Result<T, E> {
    fn with_code(self, code: u16) -> Result<T> {
        self.map_err(|e| ErrorExt::with_code(e, code))
    }
}

/// Fail with a status code, the way `anyhow::bail!` fails without one.
///
/// `ra_rpc::bail!(501, "...")` is `return Err(anyhow!("...").with_code(501))`.
/// The code is the first argument and is not optional: an error that does not
/// need to choose a status should use `anyhow::bail!` and be reported as
/// [`CODE_BAD_REQUEST`], which is the right default for "the caller sent
/// something wrong". Making the code mandatory keeps the two spellings honest
/// about which failure is which.
///
/// Everything after the code is passed to `anyhow::anyhow!`, so the format
/// arguments are the ones you already know.
///
/// ```
/// fn load(id: &str) -> anyhow::Result<()> {
///     if id.is_empty() {
///         ra_rpc::bail!(404, "no app named {id:?}");
///     }
///     Ok(())
/// }
///
/// let err = load("").unwrap_err();
/// assert_eq!(ra_rpc::code_of(&err), Some(404));
/// assert_eq!(err.to_string(), r#"no app named """#);
/// ```
#[macro_export]
macro_rules! bail {
    ($code:expr, $($arg:tt)*) => {
        return ::core::result::Result::Err($crate::ErrorExt::with_code(
            $crate::__private::anyhow!($($arg)*),
            $code,
        ))
    };
}

#[doc(hidden)]
pub mod __private {
    pub use anyhow::anyhow;
}

/// Extract the status code attached to `err`, if any.
///
/// Walks the whole error chain and returns the outermost code, so a code
/// survives `.context(..)` layers and foreign error types wrapped around it.
/// `anyhow::Error::downcast_ref` alone is not enough: it only follows anyhow's
/// own context chain and stops at the first foreign error type, which would
/// silently drop a code buried under, say, a `thiserror` wrapper.
///
/// The outermost code wins: the layer closest to the caller has the most
/// context about how the failure should be reported.
pub fn code_of(err: &anyhow::Error) -> Option<u16> {
    err.chain()
        .filter_map(|cause| cause.downcast_ref::<CodedError>())
        .map(CodedError::code)
        .next()
}

/// moka shares a failed init as `Arc<anyhow::Error>`; keep its text and status code.
pub fn from_shared(err: Arc<anyhow::Error>) -> anyhow::Error {
    let flat = anyhow::anyhow!("{err:#}");
    match code_of(&err) {
        Some(code) => flat.with_code(code),
        None => flat,
    }
}

/// Whether `method` is one the service actually implements.
///
/// `prpc-build` generates the method table and the dispatcher's match arms from
/// the same list, so this answers exactly what the dispatcher would accept.
fn is_known_method<S: PrpcService>(method: &str) -> bool {
    S::methods().as_ref().contains(&method)
}

/// Status code reported for an error that carries no code of its own.
pub const CODE_BAD_REQUEST: u16 = 400;
/// Status code reported when a requested method does not exist.
pub const CODE_NOT_FOUND: u16 = 404;
/// Status code reported when the caller is not authorized.
pub const CODE_FORBIDDEN: u16 = 403;
/// Status code reported when the request body exceeds the configured limit.
pub const CODE_PAYLOAD_TOO_LARGE: u16 = 413;
/// Status code reported for a quote failure marked as a
/// [`QuoteVerdict`](ra_tls::attestation::QuoteVerdict), such as a report data
/// mismatch or runtime events that do not replay to the quoted register.
/// Retrying will not help; guests match this rather than parsing error text.
pub const CODE_UNPROCESSABLE: u16 = 422;
/// Status code reported for a failure that may be transient (PCCS, chain RPC,
/// network), and for every quote failure not marked as a verdict, a bad
/// signature included.
pub const CODE_UNAVAILABLE: u16 = 503;

/// Map a quote verification failure to 422 if it is marked as a verdict, and to
/// 503 otherwise.
pub fn classify_quote_error(err: anyhow::Error) -> anyhow::Error {
    if ra_tls::attestation::quote_is_verdict(&err) {
        err.context("invalid quote").with_code(CODE_UNPROCESSABLE)
    } else {
        err.context("quote verification unavailable")
            .with_code(CODE_UNAVAILABLE)
    }
}

/// A pRPC call failed with an HTTP status other than 200.
#[derive(Debug, Clone, Copy)]
pub struct RpcStatusError {
    pub status: u16,
}

impl Display for RpcStatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "request failed with status {}", self.status)
    }
}

impl std::error::Error for RpcStatusError {}

pub trait RpcCall<State>: Sized {
    type PrpcService: PrpcService + From<Self> + Send + 'static;

    fn construct(context: CallContext<'_, State>) -> Result<Self>;

    async fn call(
        self,
        method: String,
        payload: Vec<u8>,
        is_json: bool,
        is_query: bool,
    ) -> (u16, Vec<u8>) {
        let (code, body) = dispatch_prpc(
            &method,
            payload,
            is_json,
            is_query,
            <Self::PrpcService as From<Self>>::from(self),
        )
        .await;
        // The dispatcher reports an unknown method as an ordinary error, so it
        // arrives here as a generic bad request. Only that case needs refining,
        // so the method table is consulted lazily: a successful call, or a
        // failure the service chose a code for, never pays for the lookup. The
        // dispatcher's own message is reused verbatim rather than rebuilt here.
        if code == CODE_BAD_REQUEST && !is_known_method::<Self::PrpcService>(&method) {
            return (CODE_NOT_FOUND, body);
        }
        (code, body)
    }
}

async fn dispatch_prpc(
    path: &str,
    data: Vec<u8>,
    json: bool,
    query: bool,
    server: impl PrpcService + Send + 'static,
) -> (u16, Vec<u8>) {
    info!("dispatching request: {}", log_text(&path));
    let result = server.dispatch_request(path, data, json, query).await;
    let (code, data) = match result {
        Ok(data) => (200, data),
        Err(err) => {
            error!("rpc error: {}", log_text(&format_args!("{err:?}")));
            // Services can attach a status code to their error; anything that
            // does not is reported as a generic bad request, as before.
            let code = code_of(&err).unwrap_or(CODE_BAD_REQUEST);
            (code, encode_error(json, &err))
        }
    };
    (code, data)
}

/// A deserializer error quotes the rejected value, so unbounded it is as long as the request.
pub const MAX_ERROR_TEXT: usize = 2048;

/// Bound an error message, dropping the middle: the error kind is in front and the input
/// position behind.
pub fn bound_error_text(error: &impl Display) -> String {
    let text = format!("{error:#}");
    if text.len() <= MAX_ERROR_TEXT {
        return text;
    }
    let head = text.floor_char_boundary(MAX_ERROR_TEXT / 2);
    let tail = text.ceil_char_boundary(text.len() - MAX_ERROR_TEXT / 2);
    format!(
        "{}... {} bytes elided ...{}",
        &text[..head],
        tail - head,
        &text[tail..]
    )
}

/// Caller-controlled text on its way into a log line: the method path, and error
/// text that quotes the request or, on the VMM, relays a guest agent's reply.
/// Bounded like an error reply, with line breaks and terminal controls blanked
/// so the caller cannot forge log lines.
pub fn log_text(text: &impl Display) -> String {
    let text = bound_error_text(text);
    dstack_types::sanitize_for_log(&text, text.len())
}

pub fn encode_error(json: bool, error: &impl Display) -> Vec<u8> {
    let error = bound_error_text(error);
    if json {
        serde_json::to_string_pretty(&serde_json::json!({ "error": error }))
            .unwrap_or_else(|_| r#"{"error": "failed to encode the error"}"#.to_string())
            .into_bytes()
    } else {
        encode_message_to_vec(&::prpc::server::ProtoError::new(error))
    }
}

#[cfg(test)]
mod bounded_error_tests {
    use super::{bound_error_text, log_text, MAX_ERROR_TEXT};

    #[test]
    fn logged_text_stays_on_one_line() {
        let logged = log_text(&"bad method\nINFO forged\r\u{2028}\u{1b}[2J");
        assert_eq!(logged, "bad method INFO forged   [2J");
        let long = log_text(&"x\n".repeat(MAX_ERROR_TEXT));
        assert!(long.contains("bytes elided") && !long.contains('\n'));
    }

    #[test]
    fn a_multi_byte_message_is_never_sliced_mid_character() {
        for filler in ["\u{e9}", "\u{4e2d}", "\u{1f600}"] {
            for extra in 0..8 {
                let message = format!("head {} tail", filler.repeat(MAX_ERROR_TEXT + extra));
                let bounded = bound_error_text(&message);
                assert!(bounded.len() <= MAX_ERROR_TEXT + 64, "{}", bounded.len());
                assert!(bounded.starts_with("head ") && bounded.ends_with(" tail"));
            }
        }
    }
}

#[cfg(test)]
mod coded_error_tests {
    use super::{code_of, ErrorExt, ResultExt};
    use anyhow::{anyhow, Context, Error};

    /// A foreign error type that keeps its source in the chain, like `thiserror`.
    #[derive(Debug)]
    struct Wrapper(Error);

    impl std::fmt::Display for Wrapper {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "wrapper")
        }
    }

    impl std::error::Error for Wrapper {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(self.0.as_ref())
        }
    }

    #[test]
    fn attaching_a_code_leaves_the_message_unchanged() {
        let plain = anyhow!("something went wrong");
        let coded = anyhow!("something went wrong").with_code(403);
        assert_eq!(format!("{plain}"), format!("{coded}"));
        assert_eq!(format!("{plain:#}"), format!("{coded:#}"));
    }

    #[test]
    fn an_error_without_a_code_reports_none() {
        assert_eq!(code_of(&anyhow!("boom")), None);
    }

    #[test]
    fn a_code_can_be_attached_to_a_result() {
        let err = Err::<(), _>(anyhow!("bad body"))
            .with_code(400)
            .unwrap_err();
        assert_eq!(code_of(&err), Some(400));
    }

    #[test]
    fn a_code_is_found_through_many_context_layers() {
        let err = Err::<(), _>(anyhow!("db down").with_code(503))
            .context("a")
            .context("b")
            .context("c")
            .unwrap_err();
        assert_eq!(code_of(&err), Some(503));
        assert_eq!(format!("{err:#}"), "c: b: a: db down");
    }

    #[test]
    fn a_code_is_found_under_a_foreign_error_type() {
        // This is the case a bare `downcast_ref::<CodedError>()` misses, because
        // anyhow stops walking at the first foreign error type.
        let err = Error::new(Wrapper(anyhow!("db down").with_code(503)));
        assert_eq!(code_of(&err), Some(503));
    }

    #[test]
    fn a_code_is_found_under_a_foreign_error_type_plus_context() {
        let err = Err::<(), _>(Error::new(Wrapper(anyhow!("db down").with_code(503))))
            .context("outer")
            .unwrap_err();
        assert_eq!(code_of(&err), Some(503));
    }

    #[test]
    fn the_outermost_code_wins() {
        assert_eq!(
            code_of(&anyhow!("db down").with_code(503).with_code(404)),
            Some(404)
        );
        let err = Err::<(), _>(anyhow!("db down").with_code(503))
            .context("mid")
            .unwrap_err()
            .with_code(404);
        assert_eq!(code_of(&err), Some(404));
    }

    /// The macro must produce exactly what the longhand does, including
    /// through the `?` and `.context(..)` layers a handler adds on the way
    /// out -- that is the whole reason a caller can trust the status it reads.
    #[test]
    fn bail_attaches_the_code_and_returns() {
        fn inner(fail: bool) -> anyhow::Result<u8> {
            if fail {
                crate::bail!(501, "no {} in this image", "nvattest");
            }
            Ok(7)
        }
        fn outer() -> anyhow::Result<u8> {
            inner(true).context("collect evidence")
        }

        assert_eq!(inner(false).unwrap(), 7, "the macro must not return early");

        let err = outer().unwrap_err();
        assert_eq!(code_of(&err), Some(501));
        assert_eq!(
            format!("{err:#}"),
            "collect evidence: no nvattest in this image"
        );
    }

    #[test]
    fn a_code_survives_a_question_mark_boundary() {
        fn inner() -> anyhow::Result<()> {
            Err(anyhow!("db down").with_code(503))
        }
        fn outer() -> anyhow::Result<()> {
            inner().context("outer failed")?;
            Ok(())
        }
        let err = outer().unwrap_err();
        assert_eq!(code_of(&err), Some(503));
        assert_eq!(format!("{err:#}"), "outer failed: db down");
    }
}

#[cfg(test)]
mod client_attestation_tests {
    use super::ClientAttestation;
    use ra_tls::{
        attestation::{Attestation, AttestationQuote, AttestationVerifier, TdxQuote},
        cert::CertRequest,
        rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256},
    };
    use std::sync::Arc;

    #[tokio::test]
    async fn resolve_returns_none_without_cert_or_extension() {
        assert!(ClientAttestation::default()
            .resolve()
            .await
            .unwrap()
            .is_none());

        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = CertRequest::builder()
            .subject("plain-cert")
            .key(&key)
            .build()
            .self_signed()
            .unwrap();
        let verifier = Arc::new(AttestationVerifier::new_prod(None).unwrap());
        let att = ClientAttestation::new(cert.der().to_vec(), key.public_key_der(), verifier);
        assert!(att.resolve().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn resolve_rejects_bad_quote() {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let bad_att = Attestation {
            quote: AttestationQuote::DstackTdx(TdxQuote {
                quote: vec![1, 2, 3],
                event_log: vec![],
            }),
            runtime_events: vec![],
            report_data: [0; 64],
            config: String::new(),
            report: (),
        }
        .into_versioned();
        let cert = CertRequest::builder()
            .subject("bad-quote")
            .key(&key)
            .attestation(&bad_att)
            .build()
            .self_signed()
            .unwrap();
        let verifier = Arc::new(AttestationVerifier::new_prod(None).unwrap());
        let bad = ClientAttestation::new(cert.der().to_vec(), key.public_key_der(), verifier);
        assert!(bad.resolve().await.is_err());
    }

    #[test]
    fn classify_quote_error_maps_verdict_to_422_and_other_to_503() {
        let verdict = anyhow::Error::new(ra_tls::attestation::QuoteVerdict::new(anyhow::anyhow!(
            "bad report_data"
        )));
        assert_eq!(
            super::code_of(&super::classify_quote_error(verdict)),
            Some(super::CODE_UNPROCESSABLE)
        );
        let transient = anyhow::anyhow!("pccs timeout");
        assert_eq!(
            super::code_of(&super::classify_quote_error(transient)),
            Some(super::CODE_UNAVAILABLE)
        );
    }
}
