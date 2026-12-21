// SPDX-FileCopyrightText: © 2024-2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use std::{
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    task::Poll,
};

use anyhow::{bail, Context, Result};
use http_client::ConnectionReuse;
use or_panic::ResultOrPanic;
use sni::extract_sni;
pub(crate) use tls_passthough::AppAddressResolver;
pub(crate) use tls_terminate::create_acceptor_with_cert_resolver;
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    runtime::Runtime,
    time::timeout,
};
use tracing::{debug, error, info, info_span, warn, Instrument};

use crate::{
    config::ProxyConfig,
    main_service::Proxy,
    models::EnteredCounter,
    pp::{get_inbound_pp_header, DisplayAddr},
};
use access_log::AccessLog;

#[derive(Debug, Clone)]
pub(crate) struct AddressInfo {
    pub ip: Ipv4Addr,
    pub counter: Arc<AtomicU64>,
    /// Instance id this address belongs to. Used to look up per-instance state
    /// (e.g. port_policy) after the racing connect picks a winner.
    pub instance_id: String,
}

pub(crate) type AddressGroup = smallvec::SmallVec<[AddressInfo; 4]>;

mod access_log;
mod adaptive_ktls;
mod balance;
/// Largest response the gateway will read from a guest agent.
///
/// `Worker.Health` returns a bool and a short list, so this is generous for the
/// poller. It is sized for the other guest-facing call: `DstackGuest.Info`
/// carries `tcb_info`, which embeds the app's entire `app_compose` -- including
/// `docker_compose_file` verbatim. Nothing caps how large an app-compose may
/// be, and a legacy CVM whose `Info` exceeds this never gets a port policy and
/// is denied permanently, so the bound has to sit well above any plausible
/// compose file rather than merely above a health response.
const MAX_GUEST_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// A prpc client for a CVM's guest agent.
///
/// The one place that decides how the gateway talks to a guest agent, because
/// that peer is the one dstack's threat model does not trust -- the reason
/// health is polled rather than pushed. Bounding the response is a per-caller
/// opt-in in `http-client` (a transport-wide cap would break `dstack vmm
/// logs`), so it has to be applied somewhere; applying it here means a new
/// guest-facing client cannot forget.
///
/// `reuse` is an argument rather than a default for the opposite reason: the
/// two guest-facing callers want different answers and neither is obviously
/// right, so the compiler asks. See [`ConnectionReuse`].
pub(crate) fn guest_agent_client(
    url: String,
    reuse: ConnectionReuse,
) -> http_client::prpc::PrpcClient {
    http_client::prpc::PrpcClient::new(url)
        .with_max_response_bytes(MAX_GUEST_RESPONSE_BYTES)
        .with_connection_reuse(reuse)
}

pub(crate) mod health_check;
mod idle;
mod io_bridge;
mod kernel_tls;
pub(crate) mod port_policy;
mod reuseport;
mod sni;
mod splice;
pub(crate) mod stats;
mod tls_passthough;
mod tls_terminate;

/// One TLS record. `extract_sni` does not reassemble records, so a larger
/// ClientHello cannot be parsed anyway.
const MAX_CLIENT_HELLO_BYTES: usize = 5 + (1 << 14);

async fn take_sni(stream: &mut TcpStream) -> Result<(Option<String>, Vec<u8>)> {
    let mut buffer = vec![0u8; 4096];
    let mut data_len = 0;
    loop {
        if data_len == buffer.len() {
            if buffer.len() >= MAX_CLIENT_HELLO_BYTES {
                bail!("no sni in the first {MAX_CLIENT_HELLO_BYTES} bytes of the client hello");
            }
            buffer.resize((buffer.len() * 2).min(MAX_CLIENT_HELLO_BYTES), 0);
        }
        // read data from stream
        let n = stream
            .read(&mut buffer[data_len..])
            .await
            .context("failed to read from incoming tcp stream")?;
        if n == 0 {
            break;
        }
        data_len += n;

        if let Some(sni) = extract_sni(&buffer[..data_len]) {
            let sni = String::from_utf8(sni.to_vec()).context("sni: invalid utf-8")?;
            // The SNI goes into DNS queries and error logs; do not echo a bad one.
            if rustls::pki_types::DnsName::try_from(sni.as_str()).is_err() {
                bail!("sni is not a valid dns name ({} bytes)", sni.len());
            }
            debug!("got sni: {sni}");
            buffer.truncate(data_len);
            return Ok((Some(sni), buffer));
        }
    }
    buffer.truncate(data_len);
    Ok((None, buffer))
}

#[derive(Debug)]
struct DstInfo {
    app_id: String,
    port: u16,
    is_tls: bool,
    is_h2: bool,
}

// Require one decimal spelling for each destination port. Port 0 is reserved,
// so reject it along with leading zeros and signs in both SNI and TXT records.
fn parse_canonical_port(port_str: &str) -> Result<u16> {
    if port_str.starts_with('0') || !port_str.bytes().all(|byte| byte.is_ascii_digit()) {
        bail!("invalid port");
    }
    port_str.parse::<u16>().context("invalid port")
}

fn parse_dst_info(subdomain: &str) -> Result<DstInfo> {
    let mut parts = subdomain.split('-');
    let app_id = parts.next().context("no app id found")?.to_owned();
    if app_id.is_empty() {
        bail!("app id is empty");
    }
    let last_part = parts.next();
    let is_tls;
    let port;
    let is_h2;
    match last_part {
        None => {
            is_tls = false;
            is_h2 = false;
            port = None;
        }
        Some(last_part) => {
            let (port_str, has_g) = match last_part.strip_suffix('g') {
                Some(without_g) => (without_g, true),
                None => (last_part, false),
            };

            let (port_str, has_s) = match port_str.strip_suffix('s') {
                Some(without_s) => (without_s, true),
                None => (port_str, false),
            };
            if has_g && has_s {
                bail!("invalid sni format: `gs` is not allowed");
            }
            is_h2 = has_g;
            is_tls = has_s;
            port = if port_str.is_empty() {
                None
            } else {
                Some(parse_canonical_port(port_str)?)
            };
        }
    };
    let port = port.unwrap_or(if is_tls { 443 } else { 80 });
    if parts.next().is_some() {
        bail!("invalid sni format");
    }
    Ok(DstInfo {
        app_id,
        port,
        is_tls,
        is_h2,
    })
}

pub static NUM_CONNECTIONS: AtomicU64 = AtomicU64::new(0);

async fn handle_connection(inbound: TcpStream, state: Proxy, log: &mut AccessLog) -> Result<()> {
    let timeouts = &state.config.proxy.timeouts;

    let pp_fut = get_inbound_pp_header(inbound, &state.config.proxy);
    let (mut inbound, pp_header) = timeout(timeouts.pp_header, pp_fut)
        .await
        .context("proxy protocol header timeout")?
        .context("failed to read proxy protocol header")?;
    debug!("client address: {}", DisplayAddr(&pp_header));
    log.client(&pp_header);

    let (sni, buffer) = timeout(timeouts.handshake, take_sni(&mut inbound))
        .await
        .context("take sni timeout")?
        .context("failed to take sni")?;
    let Some(sni) = sni else {
        bail!("no sni found");
    };
    log.sni(&sni);

    let (subdomain, base_domain) = sni.split_once('.').context("invalid sni")?;
    if state.cert_resolver.get().contains_wildcard(base_domain) {
        let dst = parse_dst_info(subdomain)?;
        debug!("dst: {dst:?}");
        log.dst(&dst);
        if dst.is_tls {
            tls_passthough::proxy_to_app(
                state,
                inbound,
                pp_header,
                buffer,
                &dst.app_id,
                dst.port,
                log,
            )
            .await
        } else {
            state.proxy(inbound, pp_header, buffer, &dst, log).await
        }
    } else {
        tls_passthough::proxy_with_sni(state, inbound, pp_header, buffer, &sni, log).await
    }
}

/// Bind one listener per configured port.
///
/// With `reuse_port` every worker binds its own listener on the same port and
/// the kernel spreads incoming connections across them, so each worker can
/// accept and serve its connections without any cross-thread handoff.
/// Accept queue depth. tokio's default is 1024, which is where SYN drops start
/// under connection bursts; both listen paths use this so they behave alike.
const LISTEN_BACKLOG: i32 = 4096;

async fn bind_listeners(config: &ProxyConfig, reuse_port: bool) -> Result<Vec<TcpListener>> {
    let mut tcp_listeners = Vec::new();
    for &port in &config.listen_port {
        let listener = {
            let addr = std::net::SocketAddr::from((config.listen_addr, port));
            let socket = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::STREAM,
                Some(socket2::Protocol::TCP),
            )
            .context("failed to create listening socket")?;
            if reuse_port {
                socket
                    .set_reuse_port(true)
                    .context("failed to set SO_REUSEPORT")?;
            }
            socket.set_reuse_address(true).ok();
            socket.set_nonblocking(true).ok();
            socket
                .bind(&addr.into())
                .with_context(|| format!("failed to bind {addr}"))?;
            socket.listen(LISTEN_BACKLOG).context("failed to listen")?;
            TcpListener::from_std(std::net::TcpListener::from(socket))
                .context("failed to register listener with tokio")?
        };
        info!("tcp bridge listening on {}:{}", config.listen_addr, port);
        tcp_listeners.push(listener);
    }
    Ok(tcp_listeners)
}

#[inline(never)]
pub async fn proxy_main(rt: &Runtime, config: &ProxyConfig, proxy: Proxy) -> Result<()> {
    let tcp_listeners = bind_listeners(config, false).await?;
    accept_loop(tcp_listeners, proxy, Some(rt), None).await
}

/// The per-connection task: everything a single proxied connection does.
/// Was this failure just the peer hanging up?
///
/// Clients disconnecting mid-connection is routine -- a browser navigating away,
/// a mobile network dropping, a load generator ending its run. Logging those at
/// error level buries the failures that are actually the gateway's fault: a 40
/// minute soak produced 379 such lines and no real errors.
fn is_peer_disconnect(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
            matches!(
                io.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionAborted
            )
        })
    })
}

fn conn_task(
    inbound: TcpStream,
    from: std::net::SocketAddr,
    proxy: Proxy,
    slot: Option<balance::CoreSlot>,
) -> impl std::future::Future<Output = ()> + Send + 'static {
    let span = info_span!("conn", id = next_connection_id());
    let conn_entered = EnteredCounter::new(&NUM_CONNECTIONS);
    async move {
        let _conn_entered = conn_entered;
        let _slot = slot;
        debug!(%from, "new connection");
        let mut log = AccessLog::new(&inbound);
        let timeouts = &proxy.config.proxy.timeouts;
        let result = timeout(timeouts.total, handle_connection(inbound, proxy, &mut log)).await;
        match &result {
            Ok(Ok(_)) => debug!("connection closed"),
            Ok(Err(e)) if is_peer_disconnect(e) => debug!("peer disconnected: {e:#}"),
            Ok(Err(e)) => error!("connection error: {e:#}"),
            Err(_) => error!("connection kept too long, force closing"),
        }
        log.finish(from, || match &result {
            Ok(Ok(_)) => "closed".into(),
            Ok(Err(e)) => format!("{e:#}"),
            Err(_) => "timed out".into(),
        });
    }
    .instrument(span)
}

/// Accept connections forever.
///
/// `rt` selects where connections run: `Some(worker_rt)` hands them to a shared
/// multi-threaded runtime, `None` keeps them on the calling thread's own
/// runtime (thread-per-core), which avoids the cross-thread handoff and the
/// work-stealing migrations that come with it.
async fn accept_loop(
    tcp_listeners: Vec<TcpListener>,
    proxy: Proxy,
    rt: Option<&Runtime>,
    mut balance: Option<(
        balance::Balancer,
        tokio::sync::mpsc::Receiver<balance::Handoff>,
    )>,
) -> Result<()> {
    if tcp_listeners.is_empty() {
        bail!("no tcp listen ports configured");
    }
    let poll_counter = AtomicUsize::new(0);
    loop {
        // Accept from any TCP listener via round-robin poll.
        let poll_start = poll_counter.fetch_add(1, Ordering::Relaxed);
        let n = tcp_listeners.len();
        let accept_next = std::future::poll_fn(|cx| {
            for j in 0..n {
                let i = (poll_start + j) % n;
                if let Poll::Ready(result) = tcp_listeners[i].poll_accept(cx) {
                    return Poll::Ready(result);
                }
            }
            Poll::Pending
        });
        // Also take connections other cores decided to give us.
        let accepted: std::io::Result<(TcpStream, std::net::SocketAddr)> = match balance.as_mut() {
            Some((_, rx)) => {
                tokio::select! {
                    r = accept_next => r,
                    Some((raw, from, slot)) = rx.recv() => {
                        // Register the handed-over socket with *this* core's reactor.
                        match TcpStream::from_std(raw) {
                            Ok(stream) => {
                                let task = conn_task(stream, from, proxy.clone(), Some(slot));
                                tokio::spawn(task);
                            }
                            Err(e) => error!("failed to adopt handed-over connection: {e}"),
                        }
                        continue;
                    }
                }
            }
            None => accept_next.await,
        };
        match accepted {
            Ok((inbound, from)) => {
                // Disable Nagle: this is a latency-sensitive proxy and small
                // request/response traffic otherwise stalls on delayed ACKs.
                let _ = inbound.set_nodelay(true);
                // In thread-per-core mode, hand the connection to a less loaded
                // core when this one is running ahead; SO_REUSEPORT's hash can
                // leave a core starved and it cannot be fixed later.
                let placed: Option<(TcpStream, Option<balance::CoreSlot>)> = match balance.as_ref()
                {
                    Some((b, _)) => b.place(inbound, from).map(|(s, slot)| (s, Some(slot))),
                    None => Some((inbound, None)),
                };
                if let Some((inbound, slot)) = placed {
                    let task = conn_task(inbound, from, proxy.clone(), slot);
                    match rt {
                        Some(rt) => {
                            rt.spawn(task);
                        }
                        None => {
                            tokio::spawn(task);
                        }
                    }
                }
            }
            Err(e) => {
                error!("failed to accept connection: {e:?}");
            }
        }
    }
}

fn next_connection_id() -> usize {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

pub fn start(config: ProxyConfig, app_state: Proxy) -> Result<()> {
    if config.thread_per_core {
        // Probe SO_REUSEPORT before committing: it is the one prerequisite the
        // thread-per-core model cannot work without, and failing to serve at all
        // is far worse than losing the optimisation.
        match probe_reuse_port(&config) {
            Ok(()) => return start_thread_per_core(config, app_state),
            Err(err) => warn!(
                "thread_per_core requested but SO_REUSEPORT is unavailable ({err:#}); \
                 falling back to the shared-runtime proxy"
            ),
        }
    }
    if config.connection_rebalance {
        // It is only wired up by the thread-per-core path: there is nothing to
        // rebalance between when every connection lands on a shared runtime.
        warn!(
            "connection_rebalance is set but has no effect without thread_per_core; \
             the shared-runtime proxy balances connections through its scheduler"
        );
    }
    std::thread::Builder::new()
        .name("proxy-main".to_string())
        .spawn(move || {
            // Create a new single-threaded runtime
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .or_panic("Failed to build Tokio runtime");

            let worker_rt = tokio::runtime::Builder::new_multi_thread()
                .thread_name("proxy-worker")
                .enable_all()
                .worker_threads(config.workers)
                .build()
                .or_panic("Failed to build Tokio runtime");

            // Run the proxy_main function in this runtime
            if let Err(err) = rt.block_on(proxy_main(&worker_rt, &config, app_state)) {
                error!(
                    "error on {}:{:?}: {err:?}",
                    config.listen_addr, config.listen_port
                );
            }
        })
        .context("Failed to spawn proxy-main thread")?;
    Ok(())
}

/// Check that a `SO_REUSEPORT` listener can actually be created and bound.
fn probe_reuse_port(config: &ProxyConfig) -> Result<()> {
    let port = *config
        .listen_port
        .first()
        .context("no tcp listen ports configured")?;
    let addr = std::net::SocketAddr::from((config.listen_addr, port));
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .context("failed to create probe socket")?;
    socket
        .set_reuse_port(true)
        .context("SO_REUSEPORT not supported")?;
    socket.set_reuse_address(true).ok();
    socket
        .bind(&addr.into())
        .with_context(|| format!("failed to bind {addr} with SO_REUSEPORT"))?;
    Ok(())
}

/// Turn kTLS off when the kernel cannot provide it.
///
/// Without the TLS ULP an immediate offload fails every handshake, which is at
/// least loud. A gated offload is worse: the connection is served from
/// userspace up to the threshold and only then fails, so the client gets a
/// successful response truncated at exactly the gate. Both are worse than never
/// offloading, and whether the ULP is there is not something the config can
/// know -- so ask the kernel once, at startup, before the acceptor is built
/// (that is also what decides whether rustls extracts session secrets at all).
///
/// This only establishes that the ULP exists. A cipher suite the kernel does
/// not implement still fails per connection, at offload time. A kernel that
/// cannot replace a TLS 1.3 key (before Linux 6.14) cannot follow a client's
/// key update, so TLS 1.3 connections are then kept in userspace.
pub fn disable_ktls_if_unsupported(config: &mut ProxyConfig) {
    if config.ktls.is_none() {
        return;
    }
    if let Err(err) = probe_ktls() {
        warn!(
            "kTLS is configured but unavailable ({err:#}); \
             falling back to userspace TLS record encryption"
        );
        config.ktls = None;
        stats::mark_ktls_unsupported();
        return;
    }
    match kernel_tls::probe_tls13_rekey() {
        Ok(()) => kernel_tls::set_tls13_offload_supported(true),
        Err(err) => warn!(
            "kTLS cannot follow TLS 1.3 key updates ({err:#}); \
             TLS 1.3 connections stay in userspace, TLS 1.2 is still offloaded"
        ),
    }
}

/// Check that the kernel exposes the TLS upper-layer protocol.
///
/// `TCP_ULP` is only accepted on an established socket, so this sets up a
/// throwaway loopback connection instead of probing a fresh one, which would
/// fail with `ENOTCONN` whether or not the ULP exists.
#[cfg(target_os = "linux")]
fn probe_ktls() -> Result<()> {
    use nix::sys::socket::{setsockopt, sockopt::TcpUlp};
    use std::net::{Ipv4Addr, TcpListener, TcpStream};

    let listener =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).context("failed to bind the probe listener")?;
    let addr = listener
        .local_addr()
        .context("failed to read the probe listener address")?;
    let client = TcpStream::connect(addr).context("failed to connect the probe socket")?;
    let _server = listener
        .accept()
        .context("failed to accept the probe socket")?;

    setsockopt(&client, TcpUlp::default(), b"tls")
        .context("kernel rejected the TLS ULP (is CONFIG_TLS enabled?)")
}

#[cfg(not(target_os = "linux"))]
fn probe_ktls() -> Result<()> {
    bail!("kernel TLS is only available on Linux")
}

/// Thread-per-core proxy: `workers` threads, each with its own single-threaded
/// runtime and its own `SO_REUSEPORT` listener.
///
/// The kernel load-balances new connections across the listeners, and a
/// connection is accepted and served entirely on one thread. That removes the
/// accept-thread -> worker handoff and the work-stealing scheduler's task
/// migrations, which together accounted for ~0.6 context switches per request
/// in the default model.
fn start_thread_per_core(config: ProxyConfig, app_state: Proxy) -> Result<()> {
    let workers = config.workers.max(1);
    // Bind every listener here, in order, rather than letting each thread bind
    // its own. The CBPF steering program that originally needed a known group
    // order is gone (see `super::reuseport`), but binding in one place is kept:
    // it keeps listener-to-core assignment deterministic across restarts, and it
    // fails startup as a whole if any bind fails, instead of leaving some cores
    // serving and others dead.
    let mut per_worker: Vec<Vec<std::net::TcpListener>> =
        (0..workers).map(|_| Vec::new()).collect();
    for &port in &config.listen_port {
        let addr = std::net::SocketAddr::from((config.listen_addr, port));
        let group = reuseport::bind_group(addr, workers, LISTEN_BACKLOG)
            .with_context(|| format!("failed to bind reuseport group on {addr}"))?;
        info!(
            "tcp bridge listening on {}:{} across {} listeners",
            config.listen_addr, port, workers
        );
        for (i, l) in group.into_iter().enumerate() {
            per_worker[i].push(l);
        }
    }

    // Per-core balancers share the connection counts; each core also gets the
    // receiving end of its handoff channel.
    let (balancers, receivers) = if config.connection_rebalance {
        let (b, r) = balance::Balancer::build(workers);
        (
            b.into_iter().map(Some).collect(),
            r.into_iter().map(Some).collect(),
        )
    } else {
        (
            (0..workers).map(|_| None).collect::<Vec<_>>(),
            (0..workers).map(|_| None).collect::<Vec<_>>(),
        )
    };

    let config = Arc::new(config);
    for (i, ((std_listeners, balancer), receiver)) in per_worker
        .into_iter()
        .zip(balancers)
        .zip(receivers)
        .enumerate()
    {
        let config = config.clone();
        let app_state = app_state.clone();
        std::thread::Builder::new()
            .name(format!("proxy-core-{i}"))
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .or_panic("Failed to build Tokio runtime");
                let result = rt.block_on(async {
                    let mut listeners = Vec::with_capacity(std_listeners.len());
                    for l in std_listeners {
                        listeners.push(
                            TcpListener::from_std(l)
                                .context("failed to register listener with tokio")?,
                        );
                    }
                    let bal = balancer.zip(receiver);
                    accept_loop(listeners, app_state, None, bal).await
                });
                if let Err(err) = result {
                    error!(
                        "proxy core {i} error on {}:{:?}: {err:?}",
                        config.listen_addr, config.listen_port
                    );
                }
            })
            .with_context(|| format!("Failed to spawn proxy-core-{i} thread"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_proxy_config() -> ProxyConfig {
        crate::config::load_config_figment(None)
            .focus("core.proxy")
            .extract()
            .expect("the shipped default config should parse")
    }

    #[test]
    fn ktls_probe_leaves_an_unconfigured_gateway_alone() {
        let mut config = default_proxy_config();
        config.ktls = None;
        disable_ktls_if_unsupported(&mut config);
        assert!(config.ktls.is_none());
    }

    #[test]
    fn ktls_survives_the_probe_only_when_the_kernel_supports_it() {
        let mut config = default_proxy_config();
        config.ktls = Some(crate::config::EngageAfter::default());
        disable_ktls_if_unsupported(&mut config);
        // Whichever way this kernel answers, the config must agree with it:
        // keeping kTLS on a kernel without the ULP is what truncates responses
        // at the gate.
        assert_eq!(config.ktls.is_some(), probe_ktls().is_ok());
    }

    /// A ClientHello whose `server_name` sits behind `filler` bytes of key share.
    fn client_hello(sni: &str, filler: usize) -> Vec<u8> {
        fn u16_prefixed(body: &[u8]) -> Vec<u8> {
            let mut out = (body.len() as u16).to_be_bytes().to_vec();
            out.extend_from_slice(body);
            out
        }

        let mut server_name = vec![0u8]; // name_type: host_name
        server_name.extend_from_slice(&u16_prefixed(sni.as_bytes()));
        let mut extensions = vec![0x00, 0x33]; // key_share
        extensions.extend_from_slice(&u16_prefixed(&vec![0u8; filler]));
        extensions.extend_from_slice(&[0x00, 0x00]); // server_name
        extensions.extend_from_slice(&u16_prefixed(&u16_prefixed(&server_name)));

        let mut body = vec![0x03, 0x03]; // legacy_version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id
        body.extend_from_slice(&u16_prefixed(&[0x13, 0x01])); // cipher_suites
        body.extend_from_slice(&[1, 0]); // compression_methods
        body.extend_from_slice(&u16_prefixed(&extensions));

        let mut handshake = vec![0x01]; // client_hello
        handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        handshake.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01]; // handshake record
        record.extend_from_slice(&u16_prefixed(&handshake));
        record
    }

    /// Feed `hello` to `take_sni`, keeping the client open so a short read is
    /// not mistaken for a hangup.
    async fn sniff(hello: Vec<u8>) -> (Result<(Option<String>, Vec<u8>)>, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut client, &hello)
            .await
            .unwrap();
        (take_sni(&mut server).await, client)
    }

    #[tokio::test]
    async fn an_sni_past_the_first_read_is_still_found() {
        let (sniffed, _client) = sniff(client_hello("app.example.com", 6000)).await;
        let (sni, _buffer) = sniffed.unwrap();
        assert_eq!(sni.as_deref(), Some("app.example.com"));
    }

    #[tokio::test]
    async fn an_sni_that_is_not_a_dns_name_is_refused_without_echoing_it() {
        let mut host = "a".repeat(4000);
        host.replace_range(10..11, "\n");
        let (sniffed, _client) = sniff(client_hello(&host, 0)).await;
        let err = sniffed.expect_err("a 4000-byte SNI was accepted");
        assert!(!format!("{err:#}").contains("aaaa"), "{err:#}");

        let host = "3327603e03f5bd1f830812ca4a789277fc31f577-8080s.app.dstack.org";
        let (sniffed, _client) = sniff(client_hello(host, 0)).await;
        assert_eq!(sniffed.unwrap().0.as_deref(), Some(host));
    }

    #[test]
    fn test_parse_canonical_port() {
        for port in ["1", "80", "65535"] {
            assert_eq!(parse_canonical_port(port).unwrap().to_string(), port);
        }
        for port in ["", "0", "08090", "+8090", "65536", "８０", "80s"] {
            assert!(parse_canonical_port(port).is_err(), "{port}");
        }
    }

    #[test]
    fn test_parse_destination() {
        // Test basic app_id only
        let result = parse_dst_info("myapp").unwrap();
        assert_eq!(result.app_id, "myapp");
        assert_eq!(result.port, 80);
        assert!(!result.is_tls);

        // Test app_id with custom port
        let result = parse_dst_info("myapp-8080").unwrap();
        assert_eq!(result.app_id, "myapp");
        assert_eq!(result.port, 8080);
        assert!(!result.is_tls);

        // Test app_id with TLS
        let result = parse_dst_info("myapp-443s").unwrap();
        assert_eq!(result.app_id, "myapp");
        assert_eq!(result.port, 443);
        assert!(result.is_tls);

        // Test app_id with custom port and TLS
        let result = parse_dst_info("myapp-8443s").unwrap();
        assert_eq!(result.app_id, "myapp");
        assert_eq!(result.port, 8443);
        assert!(result.is_tls);

        // Test default port but ends with s
        let result = parse_dst_info("myapps").unwrap();
        assert_eq!(result.app_id, "myapps");
        assert_eq!(result.port, 80);
        assert!(!result.is_tls);

        // Test default port but ends with s in port part
        let result = parse_dst_info("myapp-s").unwrap();
        assert_eq!(result.app_id, "myapp");
        assert_eq!(result.port, 443);
        assert!(result.is_tls);

        // Test app_id with custom port and HTTP/2
        let result = parse_dst_info("myapp-8090g").unwrap();
        assert_eq!(result.port, 8090);
        assert!(result.is_h2);

        // Test non-canonical port
        assert!(parse_dst_info("myapp-08090s").is_err());
    }

    /// One connection through `Proxy::proxy`; returns the group the client
    /// negotiated once the gateway has finished with the connection.
    async fn proxied_handshake(
        state: &crate::main_service::Proxy,
        dst: DstInfo,
        backend: &tokio::net::TcpListener,
        client: tokio_rustls::rustls::ClientConfig,
    ) -> Option<tokio_rustls::rustls::NamedGroup> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let gateway = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = gateway.local_addr().unwrap();
        let is_app = dst.app_id == "localhost";
        let serve = async {
            let (inbound, _) = gateway.accept().await.unwrap();
            let mut log = AccessLog::new(&inbound);
            let pp = crate::pp::get_inbound_pp_header(inbound, &state.config.proxy)
                .await
                .unwrap();
            state
                .proxy(pp.0, pp.1, Vec::new(), &dst, &mut log)
                .await
                .ok();
        };
        let app = async {
            if is_app {
                drop(backend.accept().await.unwrap());
            }
        };
        let connect = async {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(client))
                .connect("app.kx.test".try_into().unwrap(), tcp)
                .await
                .unwrap();
            let group = tls
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name());
            tls.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut response = Vec::new();
            tls.read_to_end(&mut response).await.ok();
            group
        };
        tokio::join!(serve, app, connect).2
    }

    /// Only connections terminated for an app are counted, by whether the
    /// client negotiated ML-KEM.
    #[tokio::test]
    async fn only_app_handshakes_are_counted_by_key_exchange() {
        use ra_tls::rcgen::{CertificateParams, KeyPair};
        use std::sync::Arc;
        use tokio_rustls::rustls::{self, version, NamedGroup, RootCertStore};

        let state = crate::main_service::tests::create_test_state_with(|config| {
            config.proxy.insecure_localhost_backend = true;
        })
        .await;
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["*.kx.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        state
            .cert_resolver
            .update_cert(
                "kx.test",
                &crate::kv::CertData {
                    cert_pem: cert.pem(),
                    key_pem: key.serialize_pem(),
                    not_after: now + 3600,
                    issued_by: 1,
                    issued_at: now,
                },
            )
            .unwrap();
        let client = |tls12: bool| {
            let mut roots = RootCertStore::empty();
            roots.add(cert.der().clone()).unwrap();
            let versions: &[_] = if tls12 {
                &[&version::TLS12]
            } else {
                &[&version::TLS13]
            };
            use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
            let provider = rustls::crypto::CryptoProvider {
                kx_groups: vec![kx_group::X25519MLKEM768, kx_group::X25519],
                ..default_provider()
            };
            rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth()
        };
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app = || DstInfo {
            app_id: "localhost".to_string(),
            port: backend.local_addr().unwrap().port(),
            is_tls: false,
            is_h2: false,
        };
        let health = DstInfo {
            app_id: "health".to_string(),
            port: 80,
            is_tls: false,
            is_h2: false,
        };

        let before = stats::key_exchanges();
        let counted = || {
            let now = stats::key_exchanges();
            (now.0 - before.0, now.1 - before.1)
        };
        assert_eq!(
            proxied_handshake(&state, app(), &backend, client(false)).await,
            Some(NamedGroup::X25519MLKEM768)
        );
        assert_eq!(counted(), (1, 0));
        assert_eq!(
            proxied_handshake(&state, app(), &backend, client(true)).await,
            Some(NamedGroup::X25519)
        );
        assert_eq!(counted(), (1, 1));
        assert!(proxied_handshake(&state, health, &backend, client(false))
            .await
            .is_some());
        assert_eq!(counted(), (1, 1));
    }
}
