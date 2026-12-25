// SPDX-FileCopyrightText: © 2024-2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use anyhow::Context;
use prpc::{
    client::{Error, RequestClient},
    serde_json, Message,
};
use serde::{de::DeserializeOwned, Serialize};
use std::time::Duration;

pub struct PrpcClient {
    base_url: String,
    path_append: String,
    auth_token: Option<String>,
    max_response_bytes: Option<usize>,
    request_timeout: Option<Duration>,
    connection_reuse: super::ConnectionReuse,
}

impl PrpcClient {
    pub fn new(base_url: String) -> Self {
        Self {
            base_url,
            path_append: String::new(),
            auth_token: None,
            max_response_bytes: None,
            request_timeout: None,
            connection_reuse: Default::default(),
        }
    }

    pub fn new_unix(socket_path: String, mut path: String) -> Self {
        if !path.ends_with('/') {
            path.push('/');
        }
        Self {
            base_url: format!("unix:{socket_path}"),
            path_append: path,
            auth_token: None,
            max_response_bytes: None,
            request_timeout: None,
            connection_reuse: Default::default(),
        }
    }

    /// Refuse a response larger than `max_bytes`.
    ///
    /// For callers whose peer is not trusted -- anything talking to a CVM's
    /// guest agent. Unbounded otherwise, because most peers here are local or
    /// operator-run and return as much as the caller asked for.
    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = Some(max_bytes);
        self
    }

    /// The bound in force, if any. Lets a caller assert it set one.
    pub fn max_response_bytes(&self) -> Option<usize> {
        self.max_response_bytes
    }

    /// Choose whether requests may reuse a connection. See
    /// [`super::ConnectionReuse`] for when the default is the wrong answer.
    pub fn with_connection_reuse(mut self, reuse: super::ConnectionReuse) -> Self {
        self.connection_reuse = reuse;
        self
    }

    /// The policy in force. Lets a caller assert it set the one it meant.
    pub fn connection_reuse(&self) -> super::ConnectionReuse {
        self.connection_reuse
    }

    /// Send `Authorization: Bearer <token>` with every request.
    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        let token = token.into();
        self.auth_token = (!token.is_empty()).then_some(token);
        self
    }

    /// Bound the complete request, including connection establishment, request
    /// upload, response headers, and response body.
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = Some(timeout);
        self
    }
}

/// A pRPC server answered with a status other than 200.
///
/// Carried in the returned `anyhow::Error`, so callers can tell, say, a method
/// the server does not implement from other failures without parsing text.
#[derive(Debug)]
pub struct StatusError {
    pub path: String,
    pub status: u16,
    /// The reason the server gave, if it gave one.
    pub message: Option<String>,
}

impl std::fmt::Display for StatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            path,
            status,
            message,
        } = self;
        match message {
            Some(message) => write!(f, "{path} failed with status {status}: {message}"),
            None => write!(f, "Invalid status code: {status}, path={path}"),
        }
    }
}

impl std::error::Error for StatusError {}

/// The reason a pRPC server gave for failing a JSON request, if it gave one.
///
/// Servers built on `ra-rpc` answer a failed call with `{"error": "..."}`.
/// Without it the caller learns only a status code, which says that the call
/// failed but not why.
fn server_error_message(body: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct ErrorBody {
        error: String,
    }
    serde_json::from_slice::<ErrorBody>(body)
        .ok()
        .map(|body| body.error)
}

fn normalize_json_response_body(body: &[u8]) -> &[u8] {
    if body.is_empty() {
        b"null"
    } else {
        body
    }
}

fn decode_response<R: DeserializeOwned>(
    path: String,
    status: u16,
    body: &[u8],
) -> Result<R, Error> {
    if status != 200 {
        return Err(StatusError {
            path,
            status,
            message: server_error_message(body),
        }
        .into());
    }
    let response = serde_json::from_slice(normalize_json_response_body(body))
        .context("Failed to deserialize response")?;
    Ok(response)
}

impl RequestClient for PrpcClient {
    async fn request<T, R>(&self, path: &str, body: T) -> Result<R, Error>
    where
        T: Message + Serialize,
        R: Message + DeserializeOwned,
    {
        let body = serde_json::to_vec(&body).context("Failed to serialize body")?;
        let path = format!("{}{path}?json", self.path_append);
        let auth_header;
        let mut headers: Vec<(&str, &str)> = Vec::new();
        if let Some(token) = &self.auth_token {
            auth_header = format!("Bearer {token}");
            headers.push(("Authorization", auth_header.as_str()));
        }
        let request = super::http_request_with_options(
            "POST",
            &self.base_url,
            &path,
            &body,
            &headers,
            super::RequestOptions {
                max_response_bytes: self.max_response_bytes,
                connection_reuse: self.connection_reuse,
            },
        );
        let (status, body) = match self.request_timeout {
            Some(timeout) => tokio::time::timeout(timeout, request)
                .await
                .context("pRPC request timed out")??,
            None => request.await?,
        };
        decode_response(path, status, &body)
    }
}

/// Calls over one connection, so that what is known of it holds for all of them.
#[cfg(feature = "https")]
impl RequestClient for super::https::HttpsConnection {
    async fn request<T, R>(&self, path: &str, body: T) -> Result<R, Error>
    where
        T: Message + Serialize,
        R: Message + DeserializeOwned,
    {
        let body = serde_json::to_vec(&body).context("Failed to serialize body")?;
        let path = format!("{path}?json");
        let (status, body) = self.post(&path, body, super::MAX_RESPONSE_BYTES).await?;
        decode_response(path, status, &body)
    }
}

#[cfg(test)]
mod response_tests {
    use super::{normalize_json_response_body, serde_json, PrpcClient};
    use prpc::client::RequestClient;
    use std::{future::pending, time::Duration};
    use tokio::net::TcpListener;

    #[derive(Clone, PartialEq, prpc::Message, serde::Serialize, serde::Deserialize)]
    struct Empty {}

    #[test]
    fn empty_json_response_decodes_as_unit() {
        let value: () = serde_json::from_slice(normalize_json_response_body(b""))
            .expect("empty response should decode as unit");
        assert_eq!(value, ());
    }

    #[test]
    fn a_server_error_body_yields_its_message() {
        assert_eq!(
            super::server_error_message(br#"{"error": "no such bridge"}"#).as_deref(),
            Some("no such bridge")
        );
        assert_eq!(super::server_error_message(b"<html>502</html>"), None);
    }

    #[test]
    fn non_empty_json_response_is_unchanged() {
        assert_eq!(
            normalize_json_response_body(br#"{"value":1}"#),
            br#"{"value":1}"#
        );
    }

    #[tokio::test]
    async fn request_timeout_covers_waiting_for_the_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            pending::<()>().await;
        });
        let client = PrpcClient::new(format!("http://{addr}"))
            .with_request_timeout(Duration::from_millis(50));

        let error = client
            .request::<Empty, Empty>("Test.Hang", Empty {})
            .await
            .unwrap_err();

        assert!(error.to_string().contains("pRPC request timed out"));
        server.abort();
    }
}
