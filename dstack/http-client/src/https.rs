// SPDX-FileCopyrightText: © 2024-2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! HTTPS client over a caller-supplied rustls configuration.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{self, Poll};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use hickory_resolver::{
    config::LookupIpStrategy,
    lookup_ip::LookupIp,
    net::NetError,
    proto::{
        op::Query,
        rr::{self, RecordType},
    },
    Hosts, TokioResolver,
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::http1::{self, SendRequest};
use hyper::{Request, Response, Uri};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder, MaybeHttpsStream};
use hyper_util::client::legacy::{
    connect::{dns::Name, HttpConnector},
    Client,
};
use hyper_util::rt::TokioExecutor;
use rustls::NamedGroup;
use tokio::sync::Mutex;
use tower_service::Service;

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

/// Resolves names without blocking a thread, unlike hyper's default, which runs
/// `getaddrinfo` on one that a timeout cannot stop.
///
/// Like `getaddrinfo`, it reads the system configuration on every lookup and caches
/// nothing, so that a client kept for long follows its peers to new addresses.
#[derive(Clone)]
struct DnsResolver;

async fn resolve(hosts: Hosts, name: &str) -> Result<Vec<SocketAddr>, NetError> {
    // `lookup_ip` would parse a `&str` with `from_utf8`, which refuses underscores.
    let name = rr::Name::from_ascii(name)?;
    // The resolver would look for each address family in hosts by itself, and ask DNS
    // for one that the entry leaves out.
    let mut ips: Vec<_> = [RecordType::AAAA, RecordType::A]
        .into_iter()
        .filter_map(|family| hosts.lookup_static_host(&Query::query(name.clone(), family)))
        .flat_map(LookupIp::from)
        .collect();
    if ips.is_empty() {
        let mut builder = TokioResolver::builder_tokio()?;
        builder.options_mut().ip_strategy = LookupIpStrategy::Ipv6AndIpv4;
        ips = builder.build()?.lookup_ip(name).await?.iter().collect();
    }
    Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect())
}

impl Service<Name> for DnsResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = NetError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, NetError>> + Send>>;

    fn poll_ready(&mut self, _: &mut task::Context<'_>) -> Poll<Result<(), NetError>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        Box::pin(async move {
            let hosts = Hosts::from_system()
                .inspect_err(|err| log::warn!("ignoring the unreadable hosts file: {err}"))
                .unwrap_or_default();
            Ok(resolve(hosts, name.as_str()).await?.into_iter())
        })
    }
}

/// HTTPS client whose peer checks are those of the rustls configuration, so they run
/// during the TLS handshake, before any application data is sent.
#[derive(Clone)]
pub struct HttpsClient {
    connector: HttpsConnector<HttpConnector<DnsResolver>>,
    client: Client<HttpsConnector<HttpConnector<DnsResolver>>, Full<Bytes>>,
    timeout: Duration,
}

impl HttpsClient {
    /// `timeout` bounds one whole exchange (connect, request, response body); hyper's
    /// client has none.
    pub fn new(tls_config: rustls::ClientConfig, timeout: Duration) -> Self {
        let mut http = HttpConnector::new_with_resolver(DnsResolver);
        http.enforce_http(false);
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls_config)
            .https_only()
            .enable_http1()
            .wrap_connector(http);
        Self {
            client: Client::builder(TokioExecutor::new()).build(connector.clone()),
            connector,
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

    /// Open one connection to the server at `base_url`, for a caller that decides what to
    /// send by what its TLS handshake negotiated.
    pub async fn connect(&self, base_url: &str) -> Result<HttpsConnection> {
        let base: Uri = base_url.parse().context("invalid URL")?;
        let authority = base.authority().context("the URL has no host")?.to_string();
        let mut connector = self.connector.clone();
        within(self.timeout, base_url, async {
            let stream = connector
                .call(base.clone())
                .await
                .map_err(|err| anyhow::anyhow!(err))
                .with_context(|| format!("failed to connect to {base_url}"))?;
            let MaybeHttpsStream::Https(tls) = &stream else {
                bail!("the connection to {base_url} is not over TLS");
            };
            let key_exchange = tls.inner().get_ref().1.negotiated_key_exchange_group();
            let post_quantum = is_post_quantum(key_exchange.map(|group| group.name()));
            let (sender, connection) = http1::handshake(stream).await?;
            tokio::spawn(connection);
            Ok(HttpsConnection {
                sender: Mutex::new(sender),
                base_path: base.path().trim_end_matches('/').to_string(),
                authority,
                post_quantum,
                timeout: self.timeout,
            })
        })
        .await
    }
}

/// Whether a key exchange group includes ML-KEM.
pub fn is_post_quantum(group: Option<NamedGroup>) -> bool {
    matches!(
        group,
        Some(
            NamedGroup::X25519MLKEM768
                | NamedGroup::secp256r1MLKEM768
                | NamedGroup::MLKEM512
                | NamedGroup::MLKEM768
                | NamedGroup::MLKEM1024
        )
    )
}

/// One HTTPS connection, never replaced by another: once it closes, requests fail.
pub struct HttpsConnection {
    sender: Mutex<SendRequest<Full<Bytes>>>,
    base_path: String,
    authority: String,
    post_quantum: bool,
    timeout: Duration,
}

impl HttpsConnection {
    /// Whether the TLS handshake used a post-quantum key exchange. An attacker on the path
    /// cannot turn that into false: a handshake it tampers with does not complete.
    pub fn is_post_quantum(&self) -> bool {
        self.post_quantum
    }

    /// Send a POST request and return the status and body of the response, refusing a body
    /// larger than `max_response_bytes`.
    pub async fn post(
        &self,
        path: &str,
        body: Vec<u8>,
        max_response_bytes: usize,
    ) -> Result<(u16, Bytes)> {
        let path = format!("{}/{path}", self.base_path);
        let request = Request::post(&path)
            .header("host", &self.authority)
            .body(Full::new(Bytes::from(body)))
            .context("failed to build request")?;
        within(self.timeout, &path, async {
            let mut sender = self.sender.lock().await;
            sender.ready().await.context("the connection is closed")?;
            let response = sender
                .send_request(request)
                .await
                .with_context(|| format!("failed to send request to {path}"))?;
            let status = response.status().as_u16();
            let body = read_body_bounded(response.into_body(), max_response_bytes).await?;
            Ok((status, body))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A hosts entry is the whole answer: a peer pinned to an IPv4 address must not be
    /// reached at the IPv6 address DNS has for the name.
    #[tokio::test]
    async fn a_hosts_entry_overrides_dns_for_both_address_families() {
        let mut hosts = Hosts::default();
        hosts
            .read_hosts_conf(&b"10.0.0.1 example.com\n"[..])
            .unwrap();
        let found = resolve(hosts, "example.com").await.unwrap();
        assert_eq!(found, ["10.0.0.1:0".parse().unwrap()]);
    }

    #[test]
    fn only_groups_with_ml_kem_count_as_post_quantum() {
        for group in [
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp256r1MLKEM768,
            NamedGroup::MLKEM768,
        ] {
            assert!(is_post_quantum(Some(group)), "{group:?}");
        }
        for group in [
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ] {
            assert!(!is_post_quantum(Some(group)), "{group:?}");
        }
        assert!(!is_post_quantum(None));
    }
}
