// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! What `TappdClient` puts on the wire and what it reports when the agent
//! refuses. Needs no simulator.

#![allow(deprecated)]

use dstack_sdk::tappd_client::TappdClient;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};

const REASON: &str = "app not allowed: reason X";

/// Read one request, answer `403` with a plain-text reason, return the request.
async fn refuse<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S) -> String {
    let mut buf = vec![0u8; 8192];
    let n = stream.read(&mut buf).await.unwrap();
    let reply = format!(
        "HTTP/1.1 403 Forbidden\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{REASON}",
        REASON.len()
    );
    stream.write_all(reply.as_bytes()).await.unwrap();
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

fn content_type_lines(request: &str) -> usize {
    request
        .lines()
        .filter(|line| line.to_ascii_lowercase().starts_with("content-type:"))
        .count()
}

fn assert_reports_refusal(err: &anyhow::Error, request: &str) {
    assert_eq!(content_type_lines(request), 1, "request was:\n{request}");
    let text = format!("{err:#}");
    assert!(text.contains("403"), "status missing from: {text}");
    assert!(text.contains(REASON), "reason missing from: {text}");
}

#[tokio::test]
async fn http_refusal_reports_status_and_reason() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { refuse(listener.accept().await.unwrap().0).await });

    let err = TappdClient::new(Some(&format!("http://{addr}")))
        .info()
        .await
        .unwrap_err();
    assert_reports_refusal(&err, &server.await.unwrap());
}

#[tokio::test]
async fn unix_refusal_reports_status_and_reason() {
    let path =
        std::env::temp_dir().join(format!("dstack-sdk-tappd-err-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = tokio::spawn(async move { refuse(listener.accept().await.unwrap().0).await });

    let err = TappdClient::new(Some(path.to_str().unwrap()))
        .info()
        .await
        .unwrap_err();
    assert_reports_refusal(&err, &server.await.unwrap());
}
