// SPDX-FileCopyrightText: © 2024-2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! HTTPS client over a caller-supplied rustls configuration.

use std::future::Future;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioExecutor;

/// A non-success HTTP status, kept as a typed error in the chain so a caller
/// can react to a specific code. The gateway's sync path needs to tell an HTTP
/// 403 rejection apart from a peer that is down or broken without
/// string-matching a formatted error message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpStatusError(pub u16);

impl std::fmt::Display for HttpStatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "request failed with HTTP status {}", self.0)
    }
}

impl std::error::Error for HttpStatusError {}

/// Read a peer's response body, refusing one larger than `limit`.
///
/// `Body::collect` reads to completion, so without this a peer could stream an unbounded
/// response and any limit downstream would never be reached — the memory is already gone
/// by then.
async fn read_body_bounded(body: Incoming, limit: usize) -> Result<Bytes> {
    Limited::new(body, limit)
        .collect()
        .await
        .map(|collected| collected.to_bytes())
        .map_err(|err| anyhow::anyhow!("failed to read response body (limit {limit} bytes): {err}"))
}

/// Bound one whole exchange, response body included.
async fn within<T>(
    timeout: Duration,
    url: &str,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    match tokio::time::timeout(timeout, work).await {
        Ok(result) => result,
        Err(_) => bail!("request to {url} timed out after {timeout:?}"),
    }
}

/// HTTPS client whose peer checks are those of the rustls configuration, so they run
/// during the TLS handshake, before any application data is sent.
#[derive(Clone)]
pub struct HttpsClient {
    client: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
    timeout: Duration,
}

impl HttpsClient {
    /// `timeout` bounds one whole exchange (connect, request, response body); hyper's
    /// client has none.
    pub fn new(tls_config: rustls::ClientConfig, timeout: Duration) -> Self {
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls_config)
            .https_only()
            .enable_http1()
            .build();
        Self {
            client: Client::builder(TokioExecutor::new()).build(connector),
            timeout,
        }
    }

    /// Send a POST request and return the body of a successful response, refusing one
    /// larger than `max_response_bytes`.
    pub async fn post(
        &self,
        url: &str,
        content_type: &str,
        body: Vec<u8>,
        max_response_bytes: usize,
    ) -> Result<Bytes> {
        let request = Request::post(url)
            .header("content-type", content_type)
            .body(Full::new(Bytes::from(body)))
            .context("failed to build request")?;
        within(self.timeout, url, async {
            let response: Response<Incoming> = self
                .client
                .request(request)
                .await
                .with_context(|| format!("failed to send request to {url}"))?;
            if !response.status().is_success() {
                return Err(HttpStatusError(response.status().as_u16()).into());
            }
            read_body_bounded(response.into_body(), max_response_bytes).await
        })
        .await
    }
}
