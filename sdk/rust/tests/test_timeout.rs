// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! `with_timeout` on every client, against servers that accept the connection
//! and then never answer. Needs no simulator.

#![allow(deprecated)]

use std::time::{Duration, Instant};

use dstack_sdk::dstack_client_v0::DstackClientV0;
use dstack_sdk::dstack_client_v1::DstackClientV1;
use dstack_sdk::tappd_client::TappdClient;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};

const LIMIT: Duration = Duration::from_millis(200);
// Far above `LIMIT`, so a failure to time out shows as a slow test, not a flake.
const SLACK: Duration = Duration::from_secs(5);

/// A TCP server that reads the request and never replies.
async fn silent_http() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                std::future::pending::<()>().await;
            });
        }
    });
    format!("http://{addr}")
}

/// A Unix-socket server that reads the request and never replies.
async fn silent_unix(name: &str) -> String {
    let path = std::env::temp_dir().join(format!("dstack-sdk-{name}-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                std::future::pending::<()>().await;
            });
        }
    });
    path.to_string_lossy().into_owned()
}

fn assert_timed_out<T: std::fmt::Debug>(result: anyhow::Result<T>, started: Instant) {
    let err = result.expect_err("a silent server must not succeed");
    assert!(
        err.to_string().contains("timed out"),
        "unexpected error: {err:#}"
    );
    assert!(started.elapsed() < SLACK, "took {:?}", started.elapsed());
}

#[tokio::test]
async fn v1_times_out_over_http() {
    let client = DstackClientV1::new(Some(&silent_http().await)).with_timeout(LIMIT);
    let started = Instant::now();
    assert_timed_out(client.version().await, started);
}

#[tokio::test]
async fn v1_times_out_over_unix_socket() {
    let client = DstackClientV1::new(Some(&silent_unix("v1").await)).with_timeout(LIMIT);
    let started = Instant::now();
    assert_timed_out(client.version().await, started);
}

#[tokio::test]
async fn v0_times_out_over_http_and_unix_socket() {
    for endpoint in [silent_http().await, silent_unix("v0").await] {
        let client = DstackClientV0::new(Some(&endpoint)).with_timeout(LIMIT);
        let started = Instant::now();
        assert_timed_out(client.version().await, started);
    }
}

#[tokio::test]
async fn tappd_times_out_over_http_and_unix_socket() {
    for endpoint in [silent_http().await, silent_unix("tappd").await] {
        let client = TappdClient::new(Some(&endpoint)).with_timeout(LIMIT);
        let started = Instant::now();
        assert_timed_out(client.info().await, started);
    }
}

#[tokio::test]
async fn a_prompt_answer_is_unaffected_by_the_limit() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf).await;
        let body = r#"{"version":"x","rev":"y"}"#;
        let reply = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(reply.as_bytes()).await.unwrap();
    });

    let client = DstackClientV1::new(Some(&format!("http://{addr}"))).with_timeout(SLACK);
    assert_eq!(client.version().await.unwrap().version, "x");
}
