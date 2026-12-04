// SPDX-FileCopyrightText: © 2024-2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! Traffic-triggered kernel TLS offload.
//!
//! Measurements show the two halves of kTLS pull in opposite directions:
//! enabling it costs ~30% of connection setup rate (secret extraction plus
//! kernel ULP setup per connection) but wins ~25% on bulk throughput once
//! combined with splice. Short request/response connections therefore pay the
//! setup cost and never earn it back.
//!
//! This module keeps the connection in userspace rustls after the handshake and
//! only hands it to the kernel once it has proven itself: once the configured
//! [`EngageAfter`] gate fires, the stream is drained at a TLS record boundary
//! and switched to kTLS + splice for the remainder.
//!
//! Handing over mid-stream is sound because the secrets rustls exports carry
//! the current record sequence numbers, and `CorkStream` exists precisely to
//! stop reads at a record boundary so nothing is left half-parsed.

use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use ktls::CorkStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tracing::debug;

use super::idle::IdleWatchdog;
use super::splice::{splice_bidirectional, CloseKind};
use super::tls_terminate::{offload_to_kernel, Offload, SocketParts};
use crate::config::{EngageAfter, SpliceConfig};

/// Why the userspace relay phase stopped.
enum Phase {
    /// The connection proved itself worth the offload.
    Gated,
    /// One side closed before the gate fired.
    Eof,
}

/// Relay both directions in userspace until either side closes or `gate` fires.
/// Without a gate the relay runs until the connection closes.
async fn relay_until<S>(
    tls: &mut S,
    upstream: &mut TcpStream,
    gate: Option<&EngageAfter>,
    idle: Option<Duration>,
) -> Result<Phase>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut tr, mut tw) = tokio::io::split(tls);
    let (mut ur, mut uw) = upstream.split();
    let mut down = vec![0u8; 32 * 1024];
    let mut up = vec![0u8; 32 * 1024];
    let mut moved: u64 = 0;
    let start = Instant::now();
    let mut watchdog: Option<IdleWatchdog> = match idle {
        Some(idle) => {
            let mut w = IdleWatchdog::new(idle);
            w.tick().await; // the first tick completes immediately
            Some(w)
        }
        None => None,
    };

    let phase = loop {
        // A peer that stops reading parks the write, so the watchdog must be
        // polled during it. `write_all` is not cancel-safe; single `write`s are.
        macro_rules! write_watched {
            ($w:expr, $buf:expr, $n:expr, $ctx:expr) => {{
                let n = $n;
                let mut written = 0usize;
                while written < n {
                    let count = tokio::select! {
                        () = async { match watchdog.as_mut() {
                            Some(w) => w.tick().await,
                            None => std::future::pending().await,
                        } } => {
                            if watchdog.as_mut().is_some_and(|w| w.stalled(moved)) {
                                bail!("idle timeout");
                            }
                            continue;
                        }
                        r = $w.write(&$buf[written..n]) => r.context($ctx)?,
                    };
                    if count == 0 {
                        bail!("write accepted no bytes");
                    }
                    written += count;
                    moved += count as u64;
                }
            }};
        }

        // One side closing is not the end of the connection: a client that ends
        // its request with close_notify still expects the response. Propagate
        // the EOF to that direction's peer, then drain the other direction
        // before giving up on the connection.
        macro_rules! finish_one {
            ($closing:expr, $r:expr, $w:expr, $buf:expr) => {{
                $closing.shutdown().await.ok();
                loop {
                    let n = tokio::select! {
                        () = async { match watchdog.as_mut() {
                            Some(w) => w.tick().await,
                            None => std::future::pending().await,
                        } } => {
                            // The drain is watched too: a backend that accepts the
                            // request and then never answers would otherwise hold
                            // the connection until `timeouts.total`.
                            if watchdog.as_mut().is_some_and(|w| w.stalled(moved)) {
                                bail!("idle timeout");
                            }
                            continue;
                        }
                        r = $r.read(&mut $buf) => r.context("read error")?,
                    };
                    if n == 0 {
                        break;
                    }
                    write_watched!($w, $buf, n, "write error");
                }
                $w.shutdown().await.ok();
                break Phase::Eof;
            }};
        }
        tokio::select! {
            () = async { match watchdog.as_mut() {
                Some(w) => w.tick().await,
                // No idle timeout configured: this arm must never win.
                None => std::future::pending().await,
            } } => {
                if watchdog.as_mut().is_some_and(|w| w.stalled(moved)) {
                    bail!("idle timeout");
                }
                continue;
            }
            r = tr.read(&mut down) => {
                let n = r.context("read from client failed")?;
                if n == 0 { finish_one!(uw, ur, tw, up); }
                write_watched!(uw, down, n, "write to app failed");
            }
            r = ur.read(&mut up) => {
                let n = r.context("read from app failed")?;
                if n == 0 { finish_one!(tw, tr, uw, down); }
                write_watched!(tw, up, n, "write to client failed");
            }
        }
        if gate.is_some_and(|gate| gate.reached(moved, start)) {
            // Flush before handing the socket to the kernel so no plaintext is
            // still sitting in a rustls write buffer.
            tw.flush().await.context("flush before offload failed")?;
            break Phase::Gated;
        }
    };
    Ok(phase)
}

/// Relay a freshly accepted TLS connection, upgrading it to kTLS + splice once
/// the kTLS gate fires. `splice` supplies the relay settings used afterwards.
pub(crate) async fn relay_with_adaptive_offload<IO>(
    mut tls: TlsStream<CorkStream<IO>>,
    mut upstream: TcpStream,
    ktls: &EngageAfter,
    splice: &SpliceConfig,
    idle: Option<Duration>,
) -> Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + std::os::fd::AsRawFd + ktls::AsyncReadReady,
    IO: SocketParts,
{
    match relay_until(&mut tls, &mut upstream, Some(ktls), idle).await? {
        Phase::Eof => return Ok(()),
        Phase::Gated => {}
    }
    debug!("offloading connection to kTLS after {ktls:?}");

    // config_ktls_server corks the stream, drains rustls to a record boundary
    // and installs the current traffic secrets into the kernel.
    let ktls_stream = match offload_to_kernel(tls).await? {
        Offload::Kernel(stream) => stream,
        Offload::Declined(mut tls) => {
            // A fresh relay, so the idle window restarts here.
            relay_until(&mut tls, &mut upstream, None, idle).await?;
            return Ok(());
        }
    };
    let (drained, io) = ktls_stream.into_raw();
    if let Some(drained) = drained {
        if !drained.is_empty() {
            upstream
                .write_all(&drained)
                .await
                .context("failed to flush drained data to app")?;
        }
    }
    // Same rule as the immediate offload path: the sniff remainder is raw
    // ciphertext, so it can neither be forwarded to the app nor pushed back
    // into a socket the kernel now owns. A completed handshake always consumes
    // it, so this is unreachable -- refuse rather than corrupt a stream if it
    // ever is not.
    let (buffered, tcp) = io.into_socket_parts();
    if !buffered.is_empty() {
        bail!(
            "{} bytes of unconsumed ciphertext at kTLS handover",
            buffered.len()
        );
    }
    // The client side is now a kTLS socket, so its close needs a close_notify.
    splice_bidirectional(
        tcp,
        upstream,
        splice.release_idle_pipes,
        idle,
        CloseKind::KernelTls,
    )
    .await
    .context("splice after kTLS offload failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn connected_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    /// Shrink the socket buffers so a few KiB of unread data parks a write.
    fn throttle(stream: &TcpStream) {
        let sock = socket2::SockRef::from(stream);
        sock.set_recv_buffer_size(4096).unwrap();
        sock.set_send_buffer_size(4096).unwrap();
    }

    // Real timers: a paused clock fires the watchdog before the write blocks.
    #[tokio::test]
    async fn a_client_that_stops_reading_is_reaped_by_the_idle_timeout() {
        let (client, mut tls_side) = connected_pair().await;
        let (mut upstream, mut backend) = connected_pair().await;
        for s in [&client, &tls_side, &upstream, &backend] {
            throttle(s);
        }
        let _app = tokio::spawn(async move {
            backend.write_all(&vec![0u8; 1 << 20]).await.ok();
            backend
        });

        let idle = Duration::from_secs(1);
        let relayed = tokio::time::timeout(
            idle * 10,
            relay_until(&mut tls_side, &mut upstream, None, Some(idle)),
        )
        .await
        .expect("the relay outlived its idle window");
        assert!(matches!(relayed, Err(e) if e.to_string().contains("idle timeout")));
    }

    #[tokio::test]
    async fn response_survives_a_client_half_close_before_the_gate() {
        let (mut client, mut tls_side) = connected_pair().await;
        let (mut upstream, mut backend) = connected_pair().await;
        let relay =
            tokio::spawn(
                async move { relay_until(&mut tls_side, &mut upstream, None, None).await },
            );

        client.write_all(b"ping").await.unwrap();
        client.shutdown().await.unwrap();

        let mut req = vec![0u8; 4];
        backend.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"ping");
        let mut trailing = Vec::new();
        backend.read_to_end(&mut trailing).await.unwrap();
        assert!(trailing.is_empty());
        backend.write_all(b"pong").await.unwrap();
        drop(backend);

        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"pong", "client lost the response after half-closing");
        assert!(matches!(relay.await.unwrap().unwrap(), Phase::Eof));
    }

    #[tokio::test]
    async fn request_survives_an_app_half_close_before_the_gate() {
        let (mut client, mut tls_side) = connected_pair().await;
        let (mut upstream, mut backend) = connected_pair().await;
        let relay =
            tokio::spawn(
                async move { relay_until(&mut tls_side, &mut upstream, None, None).await },
            );

        backend.write_all(b"early").await.unwrap();
        backend.shutdown().await.unwrap();

        let mut resp = vec![0u8; 5];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"early");

        client.write_all(b"late").await.unwrap();
        drop(client);

        let mut got = Vec::new();
        backend.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"late", "app lost the request after half-closing");
        assert!(matches!(relay.await.unwrap().unwrap(), Phase::Eof));
    }

    impl SocketParts for TcpStream {
        fn into_socket_parts(self) -> (Vec<u8>, TcpStream) {
            (Vec::new(), self)
        }
    }

    type ClientTls = tokio_rustls::client::TlsStream<TcpStream>;

    /// A completed handshake, with the gateway side wrapped as the proxy wraps it.
    /// Secret extraction stays off, so an unexpected offload fails loudly.
    async fn tls_pair() -> (ClientTls, TlsStream<CorkStream<TcpStream>>) {
        use ra_tls::rcgen::{CertificateParams, KeyPair};
        use std::sync::Arc;
        use tokio_rustls::rustls::{self, pki_types::PrivatePkcs8KeyDer};

        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let (client_tcp, server_tcp) = connected_pair().await;
        let (client, server) = tokio::join!(
            tokio_rustls::TlsConnector::from(Arc::new(client))
                .connect("localhost".try_into().unwrap(), client_tcp),
            tokio_rustls::TlsAcceptor::from(Arc::new(server)).accept(CorkStream::new(server_tcp)),
        );
        (client.unwrap(), server.unwrap())
    }

    /// Wait for the client's FIN, so the half-close is not racing the handover.
    async fn until_close_wait(tls: &TlsStream<CorkStream<TcpStream>>) {
        use std::os::fd::AsRawFd as _;
        const TCP_CLOSE_WAIT: u8 = 8;
        let fd = tls.get_ref().0.io.as_raw_fd();
        for _ in 0..200 {
            let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_INFO,
                    std::ptr::addr_of_mut!(info).cast(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
            if info.tcpi_state == TCP_CLOSE_WAIT {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the client's FIN never arrived");
    }

    /// A gated offload that the kernel declines because the client half-closed
    /// keeps relaying in userspace, so the response still arrives.
    #[tokio::test]
    async fn a_declined_gated_offload_still_delivers_the_response() {
        let (mut client, tls) = tls_pair().await;
        let (upstream, mut backend) = connected_pair().await;
        client.write_all(b"ping").await.unwrap();
        client.shutdown().await.unwrap();
        until_close_wait(&tls).await;

        let gate = EngageAfter {
            after_bytes: Some(1),
            after_duration: None,
        };
        let relay = tokio::spawn(async move {
            relay_with_adaptive_offload(tls, upstream, &gate, &SpliceConfig::default(), None).await
        });

        let mut req = Vec::new();
        backend.read_to_end(&mut req).await.unwrap();
        assert_eq!(req, b"ping");
        backend.write_all(b"pong").await.unwrap();
        drop(backend);

        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"pong");
        relay.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn the_kernel_declines_a_half_closed_connection() {
        let (mut client, tls) = tls_pair().await;
        client.shutdown().await.unwrap();
        until_close_wait(&tls).await;
        assert!(matches!(
            offload_to_kernel(tls).await.unwrap(),
            Offload::Declined(_)
        ));
    }

    /// A refusal the client did not cause also stays in userspace. It is
    /// produced by attaching the ULP first (`EEXIST`), or, on a kernel
    /// without the TLS ULP, by the refusal itself (`ENOENT`).
    #[tokio::test]
    async fn any_other_refusal_keeps_the_connection_in_userspace() {
        use std::os::fd::AsRawFd as _;
        let (mut client, tls) = tls_pair().await;
        let _ = ktls::setup_ulp(tls.get_ref().0.io.as_raw_fd());
        let Offload::Declined(mut tls) = offload_to_kernel(tls).await.unwrap() else {
            panic!("the kernel accepted an already-attached ULP");
        };

        client.write_all(b"ping").await.unwrap();
        let mut req = [0u8; 4];
        tls.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"ping");
        tls.write_all(b"pong").await.unwrap();
        tls.flush().await.unwrap();
        let mut resp = [0u8; 4];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");
    }
}
