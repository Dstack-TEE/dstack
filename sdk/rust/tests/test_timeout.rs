// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! `with_timeout` on every client, against servers that accept the connection
//! and then never answer. Needs no simulator.

#![allow(deprecated)]

use std::path::PathBuf;
use std::time::Duration;

use dstack_sdk::dstack_client_v0::DstackClientV0;
use dstack_sdk::dstack_client_v1::DstackClientV1;
use dstack_sdk::tappd_client::TappdClient;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::{TcpListener, UnixListener};
use tokio::time::error::Elapsed;

const LIMIT: Duration = Duration::from_millis(200);

async fn read_then_hang(mut stream: impl AsyncRead + Unpin) {
    let _ = stream.read(&mut [0u8; 4096]).await;
    std::future::pending::<()>().await;
}

/// Removes the socket file when the test ends, pass or fail.
struct SocketPath(PathBuf);

impl Drop for SocketPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Silent servers over HTTP and over a Unix socket, as client endpoints.
async fn silent_endpoints(name: &str) -> ([String; 2], SocketPath) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http = format!("http://{}", tcp.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((stream, _)) = tcp.accept().await {
            tokio::spawn(read_then_hang(stream));
        }
    });

    let path = std::env::temp_dir().join(format!("dstack-sdk-{name}-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let unix = UnixListener::bind(&path).unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = unix.accept().await {
            tokio::spawn(read_then_hang(stream));
        }
    });

    let unix_endpoint = path.to_string_lossy().into_owned();
    ([http, unix_endpoint], SocketPath(path))
}

fn assert_timed_out<T: std::fmt::Debug>(result: anyhow::Result<T>) {
    let err = result.expect_err("a silent server must not succeed");
    assert!(
        err.downcast_ref::<Elapsed>().is_some(),
        "unexpected error: {err:#}"
    );
}

#[tokio::test]
async fn v1_times_out() {
    let (endpoints, _guard) = silent_endpoints("v1").await;
    for endpoint in endpoints {
        let client = DstackClientV1::new(Some(&endpoint)).with_timeout(LIMIT);
        assert_timed_out(client.version().await);
    }
}

#[tokio::test]
async fn v0_times_out() {
    let (endpoints, _guard) = silent_endpoints("v0").await;
    for endpoint in endpoints {
        let client = DstackClientV0::new(Some(&endpoint)).with_timeout(LIMIT);
        assert_timed_out(client.version().await);
    }
}

#[tokio::test]
async fn tappd_times_out() {
    let (endpoints, _guard) = silent_endpoints("tappd").await;
    for endpoint in endpoints {
        let client = TappdClient::new(Some(&endpoint)).with_timeout(LIMIT);
        assert_timed_out(client.info().await);
    }
}
