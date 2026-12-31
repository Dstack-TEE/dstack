// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! Kernel TLS sessions: installing rustls' traffic keys into the kernel and
//! keeping them current for as long as the kernel owns the connection.
//!
//! Once a socket carries the TLS ULP, rustls no longer sees its records, so
//! everything rustls would do after the handshake has to happen here:
//!
//! - TLS 1.3 KeyUpdate from the client: the kernel stops decrypting at the
//!   KeyUpdate record (Linux 6.14+), and the next receive key has to be derived
//!   from the current traffic secret and installed before reading resumes. A
//!   KeyUpdate that asks for an update in return is answered before the next
//!   record we send.
//! - Confidentiality limits: rustls refreshes its send key (TLS 1.3) or closes
//!   the connection (TLS 1.2) before AES-GCM has encrypted too many records
//!   under one key. The kernel counts nothing, so writes are counted here.
//! - Non-data records: a `close_notify` ends the stream, any other alert fails
//!   it rather than reading as an orderly end.
//!
//! rustls only hands out the traffic *secrets* needed for key updates through
//! its unbuffered API, while the proxy runs on tokio-rustls. The secrets are
//! therefore captured from the key log while this connection's handshake is
//! polled ([`capture_secrets`]) and matched against the keys rustls extracts at
//! handover, which also accounts for any key update rustls processed while the
//! connection was still in userspace.

use std::cell::RefCell;
use std::future::{poll_fn, Future};
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::pin::{pin, Pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{ready, Context, Poll};

use anyhow::{bail, Context as _, Result};
use ktls::CorkStream;
use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags, TlsGetRecordType};
use rustls::crypto::tls13::{Hkdf, OkmBlock};
use rustls::{ConnectionTrafficSecrets, ProtocolVersion, SupportedCipherSuite};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tracing::debug;

const CONTENT_ALERT: u8 = 21;
const CONTENT_HANDSHAKE: u8 = 22;
const HANDSHAKE_KEY_UPDATE: u8 = 24;
const ALERT_WARNING: u8 = 1;
const ALERT_CLOSE_NOTIFY: u8 = 0;
const ALERT_USER_CANCELED: u8 = 90;
/// Largest TLS plaintext record, which is also what one kernel record carries.
const MAX_RECORD: usize = 1 << 14;
/// rustls handles key updates while the connection is in userspace, so the
/// secret captured at the handshake can be a few generations behind the keys
/// it hands over. A client needs this many updates before the gate fires to
/// get its connection dropped at handover instead of offloaded.
const MAX_USERSPACE_KEY_UPDATES: usize = 1024;

const CLIENT_SECRET_LABEL: &str = "CLIENT_TRAFFIC_SECRET_0";
const SERVER_SECRET_LABEL: &str = "SERVER_TRAFFIC_SECRET_0";

thread_local! {
    static CAPTURE: RefCell<Option<TrafficSecrets>> = const { RefCell::new(None) };
}

static TLS13_REKEY: AtomicBool = AtomicBool::new(false);

/// Whether the kernel can follow a TLS 1.3 key update. Without that, a TLS 1.3
/// connection stays in userspace rustls; TLS 1.2 has no key updates.
pub(crate) fn tls13_offload_supported() -> bool {
    TLS13_REKEY.load(Ordering::Relaxed)
}

pub(crate) fn set_tls13_offload_supported(supported: bool) {
    TLS13_REKEY.store(supported, Ordering::Relaxed);
}

/// The first application traffic secrets of one TLS 1.3 handshake.
#[derive(Default)]
pub(crate) struct TrafficSecrets {
    client: Option<OkmBlock>,
    server: Option<OkmBlock>,
}

/// Key log that records traffic secrets only for a handshake polled inside
/// [`capture_secrets`], and only into that handshake's own slot.
#[derive(Debug)]
pub(crate) struct CaptureKeyLog;

impl rustls::KeyLog for CaptureKeyLog {
    fn will_log(&self, label: &str) -> bool {
        matches!(label, CLIENT_SECRET_LABEL | SERVER_SECRET_LABEL)
    }

    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        CAPTURE.with_borrow_mut(|slot| {
            let Some(secrets) = slot else { return };
            let secret = Some(OkmBlock::new(secret));
            match label {
                CLIENT_SECRET_LABEL => secrets.client = secret,
                SERVER_SECRET_LABEL => secrets.server = secret,
                _ => {}
            }
        });
    }
}

/// Run a TLS handshake and collect the traffic secrets it logs.
///
/// rustls calls the key log synchronously while the handshake future is
/// polled, so a thread-local slot installed around each poll can only see this
/// connection's secrets.
pub(crate) async fn capture_secrets<F: Future>(fut: F) -> (F::Output, TrafficSecrets) {
    let mut fut = pin!(fut);
    let mut slot = Some(TrafficSecrets::default());
    let output = poll_fn(|cx| {
        CAPTURE.set(slot.take());
        let poll = fut.as_mut().poll(cx);
        slot = CAPTURE.take();
        poll
    })
    .await;
    (output, slot.unwrap_or_default())
}

#[derive(Clone, Copy, Debug)]
enum Cipher {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20Poly1305,
}

impl Cipher {
    fn of(secrets: &ConnectionTrafficSecrets) -> io::Result<(Self, &[u8], &[u8])> {
        Ok(match secrets {
            // rustls reports TLS 1.2 AES-256-GCM as `Aes128Gcm` with a 32-byte key.
            ConnectionTrafficSecrets::Aes128Gcm { key, iv } if key.as_ref().len() == 32 => {
                (Self::Aes256Gcm, key.as_ref(), iv.as_ref())
            }
            ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
                (Self::Aes128Gcm, key.as_ref(), iv.as_ref())
            }
            ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
                (Self::Aes256Gcm, key.as_ref(), iv.as_ref())
            }
            ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
                (Self::Chacha20Poly1305, key.as_ref(), iv.as_ref())
            }
            _ => return Err(invalid("cipher suite not supported by kernel TLS")),
        })
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::Chacha20Poly1305 => 32,
        }
    }
}

/// `struct tls12_crypto_info_*` for one direction, as `setsockopt(SOL_TLS)` takes it.
enum CryptoInfo {
    Aes128Gcm(libc::tls12_crypto_info_aes_gcm_128),
    Aes256Gcm(libc::tls12_crypto_info_aes_gcm_256),
    Chacha20Poly1305(libc::tls12_crypto_info_chacha20_poly1305),
}

impl CryptoInfo {
    fn new(version: u16, cipher: Cipher, key: &[u8], iv: &[u8], seq: u64) -> io::Result<Self> {
        fn copy<const N: usize>(bytes: &[u8]) -> io::Result<[u8; N]> {
            bytes
                .try_into()
                .map_err(|_| invalid("traffic key material has the wrong length"))
        }
        let (salt, gcm_iv) = iv.split_at(4.min(iv.len()));
        let rec_seq = seq.to_be_bytes();
        Ok(match cipher {
            Cipher::Aes128Gcm => Self::Aes128Gcm(libc::tls12_crypto_info_aes_gcm_128 {
                info: libc::tls_crypto_info {
                    version,
                    cipher_type: libc::TLS_CIPHER_AES_GCM_128,
                },
                iv: copy(gcm_iv)?,
                key: copy(key)?,
                salt: copy(salt)?,
                rec_seq,
            }),
            Cipher::Aes256Gcm => Self::Aes256Gcm(libc::tls12_crypto_info_aes_gcm_256 {
                info: libc::tls_crypto_info {
                    version,
                    cipher_type: libc::TLS_CIPHER_AES_GCM_256,
                },
                iv: copy(gcm_iv)?,
                key: copy(key)?,
                salt: copy(salt)?,
                rec_seq,
            }),
            Cipher::Chacha20Poly1305 => {
                Self::Chacha20Poly1305(libc::tls12_crypto_info_chacha20_poly1305 {
                    info: libc::tls_crypto_info {
                        version,
                        cipher_type: libc::TLS_CIPHER_CHACHA20_POLY1305,
                    },
                    iv: copy(iv)?,
                    key: copy(key)?,
                    salt: [],
                    rec_seq,
                })
            }
        })
    }

    fn install(&self, fd: RawFd, direction: libc::c_int) -> io::Result<()> {
        let (ptr, len) = match self {
            Self::Aes128Gcm(info) => raw(info),
            Self::Aes256Gcm(info) => raw(info),
            Self::Chacha20Poly1305(info) => raw(info),
        };
        // SAFETY: `ptr` points to a live `tls12_crypto_info_*` of `len` bytes.
        let rc = unsafe { libc::setsockopt(fd, libc::SOL_TLS, direction, ptr, len) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

fn raw<T>(info: &T) -> (*const libc::c_void, libc::socklen_t) {
    (
        std::ptr::from_ref(info).cast(),
        std::mem::size_of::<T>() as libc::socklen_t,
    )
}

impl Drop for CryptoInfo {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        match self {
            Self::Aes128Gcm(info) => info.key.zeroize(),
            Self::Aes256Gcm(info) => info.key.zeroize(),
            Self::Chacha20Poly1305(info) => info.key.zeroize(),
        }
    }
}

/// The record sequence number the kernel will use for its next sent record.
fn next_tx_seq(fd: RawFd, cipher: Cipher) -> io::Result<u64> {
    fn read<T>(fd: RawFd, rec_seq: impl FnOnce(&T) -> [u8; 8]) -> io::Result<u64> {
        let mut info = std::mem::MaybeUninit::<T>::zeroed();
        let mut len = std::mem::size_of::<T>() as libc::socklen_t;
        // SAFETY: the kernel writes at most `len` bytes into `info`, which is
        // zero-initialised and valid for any bit pattern of a C struct of bytes.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_TLS,
                libc::TLS_TX,
                info.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: zero-initialised above and possibly overwritten by the kernel.
        let info = unsafe { info.assume_init() };
        Ok(u64::from_be_bytes(rec_seq(&info)))
    }
    match cipher {
        Cipher::Aes128Gcm => read(fd, |i: &libc::tls12_crypto_info_aes_gcm_128| i.rec_seq),
        Cipher::Aes256Gcm => read(fd, |i: &libc::tls12_crypto_info_aes_gcm_256| i.rec_seq),
        Cipher::Chacha20Poly1305 => read(fd, |i: &libc::tls12_crypto_info_chacha20_poly1305| {
            i.rec_seq
        }),
    }
}

/// `HKDF-Expand-Label(secret, label, "", out.len())` from RFC 8446 section 7.1.
fn expand_label(hkdf: &dyn Hkdf, secret: &OkmBlock, label: &[u8], out: &mut [u8]) {
    let expander = hkdf.expander_for_okm(secret);
    let len = (out.len() as u16).to_be_bytes();
    let label_len = [(b"tls13 ".len() + label.len()) as u8];
    // The only failure is an output longer than 255 hash blocks.
    let _ = expander.expand_slice(&[&len, &label_len, b"tls13 ", label, &[0]], out);
}

/// One direction's TLS 1.3 traffic secret.
struct Tls13Secret {
    hkdf: &'static dyn Hkdf,
    cipher: Cipher,
    secret: OkmBlock,
}

impl Tls13Secret {
    /// Advance to the next generation (RFC 8446 section 7.2).
    fn update(&mut self) {
        let mut next = [0u8; OkmBlock::MAX_LEN];
        let next = &mut next[..self.secret.as_ref().len()];
        expand_label(self.hkdf, &self.secret, b"traffic upd", next);
        self.secret = OkmBlock::new(next);
        zeroize::Zeroize::zeroize(next);
    }

    fn crypto_info(&self) -> io::Result<CryptoInfo> {
        let mut key = [0u8; 32];
        let key = &mut key[..self.cipher.key_len()];
        let mut iv = [0u8; 12];
        expand_label(self.hkdf, &self.secret, b"key", key);
        expand_label(self.hkdf, &self.secret, b"iv", &mut iv);
        let info = CryptoInfo::new(libc::TLS_1_3_VERSION, self.cipher, key, &iv, 0);
        zeroize::Zeroize::zeroize(key);
        info
    }

    /// Step the captured secret forward until it yields the key rustls
    /// extracted, so it reflects updates rustls handled in userspace.
    fn catch_up(&mut self, key: &[u8]) -> io::Result<()> {
        for _ in 0..=MAX_USERSPACE_KEY_UPDATES {
            let mut derived = [0u8; 32];
            let derived = &mut derived[..self.cipher.key_len()];
            expand_label(self.hkdf, &self.secret, b"key", derived);
            let found = derived == key;
            zeroize::Zeroize::zeroize(derived);
            if found {
                return Ok(());
            }
            self.update();
        }
        Err(invalid(
            "captured traffic secret does not match the handed-over keys",
        ))
    }
}

/// Whether a read hit the end of the client's data or should be retried.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Control {
    /// The client sent `close_notify`.
    Closed,
    /// The record was handled; read again.
    Continue,
}

struct State {
    rx: Option<Tls13Secret>,
    tx: Option<Tls13Secret>,
    /// Upper bound on records sent under the current send key.
    sent: u64,
    /// The client asked for a key update we have not sent yet.
    tx_update_requested: bool,
    closed: bool,
}

/// What the kernel cannot do on its own for one offloaded connection.
pub(crate) struct Session {
    cipher: Cipher,
    tls13: bool,
    /// Records one send key may protect: AES-GCM's confidentiality limit.
    limit: u64,
    state: Mutex<State>,
}

impl Session {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Handle the non-data record the kernel refused to return as data.
    pub(crate) fn read_control(&self, fd: RawFd) -> io::Result<Control> {
        let mut buf = [0u8; MAX_RECORD];
        let (content_type, len) = recv_record(fd, &mut buf)?;
        let record = &buf[..len];
        match (content_type, record) {
            (CONTENT_ALERT, [_, ALERT_CLOSE_NOTIFY]) => Ok(Control::Closed),
            (CONTENT_ALERT, [ALERT_WARNING, ALERT_USER_CANCELED]) => Ok(Control::Continue),
            // TLS 1.2 warnings other than close_notify do not end the session.
            (CONTENT_ALERT, [ALERT_WARNING, _]) if !self.tls13 => Ok(Control::Continue),
            (CONTENT_ALERT, [_, description]) => Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                format!("client sent TLS alert {description}"),
            )),
            (CONTENT_HANDSHAKE, [HANDSHAKE_KEY_UPDATE, 0, 0, 1, request @ (0 | 1)]) => {
                let mut state = self.lock();
                let rx = state
                    .rx
                    .as_mut()
                    .ok_or_else(|| invalid("key update on a TLS 1.2 connection"))?;
                rx.update();
                rx.crypto_info()?.install(fd, libc::TLS_RX)?;
                state.tx_update_requested |= *request == 1;
                debug!(
                    update_requested = *request == 1,
                    "followed a client key update"
                );
                Ok(Control::Continue)
            }
            _ => Err(invalid("unexpected post-handshake message")),
        }
    }

    /// Account for `len` bytes about to be sent, first sending a key update the
    /// client asked for or the confidentiality limit calls for.
    ///
    /// A `WouldBlock` leaves the pending update in place: retry once writable.
    pub(crate) fn before_write(&self, fd: RawFd, len: usize) -> io::Result<()> {
        let mut state = self.lock();
        // A splice of `len` bytes completes at most one record already open
        // and starts at most one more per `MAX_RECORD` bytes.
        let records = len.div_ceil(MAX_RECORD) as u64 + 1;
        state.sent = state.sent.saturating_add(records);
        if !state.tx_update_requested {
            if state.sent < self.limit {
                return Ok(());
            }
            // The estimate reached the limit; ask the kernel for the real count.
            state.sent = next_tx_seq(fd, self.cipher)?.saturating_add(records);
            if state.sent < self.limit {
                return Ok(());
            }
        }
        let state = &mut *state;
        let Some(tx) = state.tx.as_mut() else {
            // TLS 1.2 cannot change keys; end the connection like rustls does.
            if !state.closed {
                send_record(fd, CONTENT_ALERT, &[ALERT_WARNING, ALERT_CLOSE_NOTIFY])?;
                state.closed = true;
            }
            return Err(io::Error::other(
                "TLS 1.2 send key reached its confidentiality limit",
            ));
        };
        send_record(fd, CONTENT_HANDSHAKE, &[HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0])?;
        tx.update();
        tx.crypto_info()?.install(fd, libc::TLS_TX)?;
        state.sent = records;
        state.tx_update_requested = false;
        debug!("updated the kTLS send key");
        Ok(())
    }

    /// Send `close_notify`, once.
    pub(crate) fn close_notify(&self, fd: RawFd) -> io::Result<()> {
        let mut state = self.lock();
        if !state.closed {
            send_record(fd, CONTENT_ALERT, &[ALERT_WARNING, ALERT_CLOSE_NOTIFY])?;
            state.closed = true;
        }
        Ok(())
    }
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Read one non-data record with its content type.
fn recv_record(fd: RawFd, buf: &mut [u8]) -> io::Result<(u8, usize)> {
    let mut cmsg = nix::cmsg_space!(u8);
    let mut iov = [io::IoSliceMut::new(buf)];
    let msg = recvmsg::<()>(fd, &mut iov, Some(&mut cmsg), MsgFlags::MSG_DONTWAIT)?;
    let content_type = match msg.cmsgs()?.next() {
        Some(ControlMessageOwned::TlsGetRecordType(TlsGetRecordType::Alert)) => CONTENT_ALERT,
        Some(ControlMessageOwned::TlsGetRecordType(TlsGetRecordType::Handshake)) => {
            CONTENT_HANDSHAKE
        }
        Some(ControlMessageOwned::TlsGetRecordType(t)) => {
            debug!("unexpected TLS record type {t:?}");
            return Err(invalid("unexpected TLS record type"));
        }
        _ => return Err(invalid("kernel returned a record without its type")),
    };
    Ok((content_type, msg.bytes))
}

/// Send one record of the given content type through the kernel.
fn send_record(fd: RawFd, content_type: u8, payload: &[u8]) -> io::Result<()> {
    // Aligned for `cmsghdr` and large enough for `CMSG_SPACE(1)`.
    let mut control = [0u64; 4];
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    // SAFETY: `msghdr` is a plain C struct; an all-zero value is valid, and the
    // fields `sendmsg` reads are set below. `control` outlives the call and
    // holds `CMSG_SPACE(1)` bytes, so the first header and its one data byte
    // are in bounds.
    let sent = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(1) as _;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_TLS;
        (*cmsg).cmsg_type = libc::TLS_SET_RECORD_TYPE;
        (*cmsg).cmsg_len = libc::CMSG_LEN(1) as _;
        *libc::CMSG_DATA(cmsg) = content_type;
        libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL)
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    if sent as usize != payload.len() {
        return Err(io::Error::other(
            "kernel accepted part of a TLS control record",
        ));
    }
    Ok(())
}

/// A connection the kernel now encrypts.
pub(crate) struct Offloaded {
    pub tcp: TcpStream,
    /// Plaintext rustls had already decrypted; owed to the app first.
    pub drained: Vec<u8>,
    pub session: Arc<Session>,
}

/// Attach the TLS ULP. The kernel only accepts it on an established socket and
/// reports any other state as `ENOTCONN`.
pub(crate) fn attach_ulp(fd: RawFd) -> io::Result<()> {
    // SAFETY: the option value is the 3-byte name it is declared to be.
    let rc =
        unsafe { libc::setsockopt(fd, libc::SOL_TCP, libc::TCP_ULP, b"tls".as_ptr().cast(), 3) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Whether this connection can be handed to the kernel at all.
pub(crate) fn can_offload(
    version: Option<ProtocolVersion>,
    secrets: &TrafficSecrets,
) -> std::result::Result<(), &'static str> {
    if version != Some(ProtocolVersion::TLSv1_3) {
        return Ok(());
    }
    if !tls13_offload_supported() {
        return Err("the kernel cannot follow TLS 1.3 key updates");
    }
    if secrets.client.is_none() || secrets.server.is_none() {
        return Err("no traffic secrets were captured for this TLS 1.3 handshake");
    }
    Ok(())
}

/// Drain rustls to a record boundary and install its keys into the kernel.
///
/// The TLS ULP must already be attached. `can_offload` must have accepted
/// the connection.
pub(crate) async fn install<IO>(
    mut tls: TlsStream<CorkStream<IO>>,
    secrets: TrafficSecrets,
) -> Result<Offloaded>
where
    IO: AsyncRead
        + AsyncWrite
        + Unpin
        + AsRawFd
        + ktls::AsyncReadReady
        + super::tls_terminate::SocketParts,
{
    tls.get_mut().0.corked = true;
    let drained = drain(&mut tls)
        .await
        .context("failed to drain the rustls stream")?;
    // rustls answers a requested key update by switching to the next send key
    // at once and holding the KeyUpdate record back until its next write, and
    // the extracted secrets do not account for it. Any write pushes it out, so
    // write nothing and flush; otherwise the client never learns of the key
    // the kernel is about to use.
    std::io::Write::write(&mut tls.get_mut().1.writer(), &[])
        .context("failed to queue a pending key update")?;
    tls.flush()
        .await
        .context("failed to flush rustls before kTLS handover")?;
    let (io, conn) = tls.into_inner();
    let suite = conn
        .negotiated_cipher_suite()
        .context("no negotiated cipher suite")?;
    let extracted = conn
        .dangerous_extract_secrets()
        .context("failed to extract traffic secrets")?;
    let (buffered, tcp) = io.io.into_socket_parts();
    // Whatever is left in front of the socket is raw ciphertext from the SNI
    // sniff: it can neither be forwarded to the app nor pushed back into a
    // socket the kernel now owns. A completed handshake always consumes it.
    if !buffered.is_empty() {
        bail!(
            "{} bytes of unconsumed ciphertext at kTLS handover",
            buffered.len()
        );
    }

    let (tx_seq, tx) = &extracted.tx;
    let (rx_seq, rx) = &extracted.rx;
    let (cipher, tx_key, tx_iv) = Cipher::of(tx)?;
    let (_, rx_key, rx_iv) = Cipher::of(rx)?;
    let (version, limit, keys) = match suite {
        SupportedCipherSuite::Tls12(suite) => (
            libc::TLS_1_2_VERSION,
            suite.common.confidentiality_limit,
            None,
        ),
        SupportedCipherSuite::Tls13(suite) => {
            let secret = |secret: Option<OkmBlock>| {
                secret.map(|secret| Tls13Secret {
                    hkdf: suite.hkdf_provider,
                    cipher,
                    secret,
                })
            };
            let (Some(mut client), Some(mut server)) =
                (secret(secrets.client), secret(secrets.server))
            else {
                bail!("no traffic secrets were captured for this TLS 1.3 handshake");
            };
            client.catch_up(rx_key)?;
            server.catch_up(tx_key)?;
            (
                libc::TLS_1_3_VERSION,
                suite.common.confidentiality_limit,
                Some((client, server)),
            )
        }
    };
    let fd = tcp.as_raw_fd();
    CryptoInfo::new(version, cipher, tx_key, tx_iv, *tx_seq)?
        .install(fd, libc::TLS_TX)
        .context("failed to install the kTLS send key")?;
    CryptoInfo::new(version, cipher, rx_key, rx_iv, *rx_seq)?
        .install(fd, libc::TLS_RX)
        .context("failed to install the kTLS receive key")?;

    let (rx, tx) = keys.unzip();
    Ok(Offloaded {
        tcp,
        drained,
        session: Arc::new(Session {
            cipher,
            tls13: rx.is_some(),
            limit,
            state: Mutex::new(State {
                rx,
                tx,
                sent: *tx_seq,
                tx_update_requested: false,
                closed: false,
            }),
        }),
    })
}

/// Read what rustls already decrypted, up to the record boundary `CorkStream`
/// stops at.
async fn drain(tls: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut drained = Vec::new();
    // On the heap: this future is part of every connection's task.
    let mut buf = vec![0u8; MAX_RECORD];
    loop {
        match tls.read(&mut buf).await {
            Ok(0) => return Ok(drained),
            Ok(n) => drained.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(drained),
            Err(e) => return Err(e),
        }
    }
}

/// Check, on a throwaway loopback connection, that the kernel accepts a second
/// TLS 1.3 key for a socket, which is what following a key update takes
/// (Linux 6.14+).
pub(crate) fn probe_tls13_rekey() -> Result<()> {
    use std::net::{Ipv4Addr, TcpListener, TcpStream};

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let client = TcpStream::connect(listener.local_addr()?)?;
    let _server = listener.accept()?;
    let fd = client.as_raw_fd();
    attach_ulp(fd).context("kernel rejected the TLS ULP")?;
    let info = CryptoInfo::new(
        libc::TLS_1_3_VERSION,
        Cipher::Aes128Gcm,
        &[0; 16],
        &[0; 12],
        0,
    )?;
    info.install(fd, libc::TLS_TX)
        .context("kernel rejected a TLS 1.3 AES-128-GCM key")?;
    info.install(fd, libc::TLS_TX)
        .context("kernel cannot replace a TLS 1.3 key (needs Linux 6.14+)")
}

/// A kernel TLS socket relayed through userspace reads and writes, for when
/// `tcp_splice` is off.
pub(crate) struct KernelTlsStream {
    tcp: TcpStream,
    drained: Vec<u8>,
    session: Arc<Session>,
    read_closed: bool,
}

impl KernelTlsStream {
    pub(crate) fn new(offloaded: Offloaded) -> Self {
        Self {
            tcp: offloaded.tcp,
            drained: offloaded.drained,
            session: offloaded.session,
            read_closed: false,
        }
    }
}

impl AsyncRead for KernelTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.drained.is_empty() {
            let n = this.drained.len().min(buf.remaining());
            buf.put_slice(&this.drained[..n]);
            this.drained.drain(..n);
            return Poll::Ready(Ok(()));
        }
        if this.read_closed {
            return Poll::Ready(Ok(()));
        }
        loop {
            match ready!(Pin::new(&mut this.tcp).poll_read(cx, buf)) {
                // A plain read reports a non-data record as EIO.
                Err(e) if e.raw_os_error() == Some(libc::EIO) => {
                    match this.session.read_control(this.tcp.as_raw_fd())? {
                        Control::Closed => {
                            this.read_closed = true;
                            return Poll::Ready(Ok(()));
                        }
                        Control::Continue => continue,
                    }
                }
                result => return Poll::Ready(result),
            }
        }
    }
}

impl AsyncWrite for KernelTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        loop {
            match this.session.before_write(this.tcp.as_raw_fd(), buf.len()) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    ready!(this.tcp.poll_write_ready(cx))?;
                }
                result => break result?,
            }
        }
        Pin::new(&mut this.tcp).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tcp).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match this.session.close_notify(this.tcp.as_raw_fd()) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    ready!(this.tcp.poll_write_ready(cx))?;
                }
                result => break result?,
            }
        }
        Pin::new(&mut this.tcp).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer;
    use tokio_rustls::rustls::{self, SupportedProtocolVersion};

    use crate::proxy::splice::{splice_bidirectional, CloseKind};

    type ClientTls = tokio_rustls::client::TlsStream<TcpStream>;
    type ServerTls = TlsStream<CorkStream<TcpStream>>;

    async fn connected_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    /// A completed handshake set up as the proxy sets it up for kTLS.
    async fn handshake(
        version: &'static SupportedProtocolVersion,
    ) -> (ClientTls, ServerTls, TrafficSecrets) {
        use ra_tls::rcgen::{CertificateParams, KeyPair};

        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        server.enable_secret_extraction = true;
        server.key_log = Arc::new(CaptureKeyLog);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let mut client = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.enable_secret_extraction = true;

        let (client_tcp, server_tcp) = connected_pair().await;
        let (client, (server, secrets)) = tokio::join!(
            tokio_rustls::TlsConnector::from(Arc::new(client))
                .connect("localhost".try_into().unwrap(), client_tcp),
            capture_secrets(
                tokio_rustls::TlsAcceptor::from(Arc::new(server))
                    .accept(CorkStream::new(server_tcp))
            ),
        );
        (client.unwrap(), server.unwrap(), secrets)
    }

    async fn offload(server: ServerTls, secrets: TrafficSecrets) -> Offloaded {
        attach_ulp(server.get_ref().0.io.as_raw_fd()).unwrap();
        install(server, secrets).await.unwrap()
    }

    /// Some CI runners have no TLS ULP at all.
    fn kernel_has_tls() -> bool {
        let available = crate::proxy::probe_ktls().is_ok();
        if !available {
            eprintln!("skipped: this kernel has no TLS ULP");
        }
        available
    }

    /// Following a key update needs Linux 6.14+; older kernels keep TLS 1.3
    /// in userspace, so there is nothing to test there.
    fn kernel_rekeys() -> bool {
        let supported = probe_tls13_rekey().is_ok();
        if !supported {
            eprintln!("skipped: this kernel cannot replace a kTLS key");
        }
        supported
    }

    /// Ask for a key update, then check the server's reply under the new keys
    /// and that the kernel really switched send keys (the sequence restarts).
    async fn exchange_after_key_update(client: &mut ClientTls, server: &mut KernelTlsStream) {
        for round in 0..3u8 {
            client.get_mut().1.refresh_traffic_keys().unwrap();
            client.write_all(&[round]).await.unwrap();
            client.flush().await.unwrap();
            let mut byte = [0u8];
            server.read_exact(&mut byte).await.unwrap();
            assert_eq!(byte[0], round);

            server.write_all(&[round]).await.unwrap();
            client.read_exact(&mut byte).await.unwrap();
            assert_eq!(byte[0], round);
            let seq = next_tx_seq(server.tcp.as_raw_fd(), server.session.cipher).unwrap();
            assert_eq!(seq, 1, "the reply was not sent under a fresh key");
        }
    }

    #[tokio::test]
    async fn follows_client_key_updates() {
        if !kernel_rekeys() {
            return;
        }
        let (mut client, server, secrets) = handshake(&rustls::version::TLS13).await;
        let mut server = KernelTlsStream::new(offload(server, secrets).await);
        exchange_after_key_update(&mut client, &mut server).await;
    }

    /// rustls follows updates on its own while the connection is in
    /// userspace; the handover must start from the generation it reached.
    #[tokio::test]
    async fn catches_up_with_key_updates_made_in_userspace() {
        if !kernel_rekeys() {
            return;
        }
        let (mut client, mut server, secrets) = handshake(&rustls::version::TLS13).await;
        for _ in 0..2 {
            client.get_mut().1.refresh_traffic_keys().unwrap();
            client.write_all(b"u").await.unwrap();
            client.flush().await.unwrap();
            let mut byte = [0u8];
            server.read_exact(&mut byte).await.unwrap();
            server.write_all(b"u").await.unwrap();
            server.flush().await.unwrap();
            client.read_exact(&mut byte).await.unwrap();
        }
        let mut server = KernelTlsStream::new(offload(server, secrets).await);
        exchange_after_key_update(&mut client, &mut server).await;
    }

    /// rustls answers a requested update by queueing its KeyUpdate and
    /// switching to the next send key at once; the KeyUpdate itself only goes
    /// out with the next write. A handover in between must still send it, or
    /// the client cannot read anything the kernel sends.
    #[tokio::test]
    async fn a_key_update_rustls_owes_is_sent_before_handover() {
        if !kernel_has_tls() {
            return;
        }
        let (mut client, mut server, secrets) = handshake(&rustls::version::TLS13).await;
        client.get_mut().1.refresh_traffic_keys().unwrap();
        client.write_all(b"q").await.unwrap();
        client.flush().await.unwrap();
        let mut byte = [0u8];
        server.read_exact(&mut byte).await.unwrap();
        // No server write here: the reply is still queued inside rustls.
        let mut server = KernelTlsStream::new(offload(server, secrets).await);
        server.write_all(b"r").await.unwrap();
        client.read_exact(&mut byte).await.unwrap();
        assert_eq!(&byte, b"r");
    }

    #[tokio::test]
    async fn the_splice_relay_follows_client_key_updates() {
        if !kernel_rekeys() {
            return;
        }
        let (mut client, server, secrets) = handshake(&rustls::version::TLS13).await;
        let offloaded = offload(server, secrets).await;
        let (upstream, mut backend) = connected_pair().await;
        let relay = tokio::spawn(splice_bidirectional(
            offloaded.tcp,
            upstream,
            false,
            None,
            CloseKind::KernelTls(offloaded.session),
        ));
        for round in 0..3u8 {
            client.get_mut().1.refresh_traffic_keys().unwrap();
            client.write_all(&[round]).await.unwrap();
            client.flush().await.unwrap();
            let mut byte = [0u8];
            backend.read_exact(&mut byte).await.unwrap();
            assert_eq!(byte[0], round);
            backend.write_all(&[round]).await.unwrap();
            client.read_exact(&mut byte).await.unwrap();
            assert_eq!(byte[0], round);
        }
        client.shutdown().await.unwrap();
        let mut rest = Vec::new();
        backend.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
        drop(backend);
        client.read_to_end(&mut rest).await.unwrap();
        relay.await.unwrap().unwrap();
    }

    /// Near the confidentiality limit TLS 1.3 refreshes the send key.
    #[tokio::test]
    async fn the_send_key_is_refreshed_at_the_record_limit() {
        if !kernel_rekeys() {
            return;
        }
        let (mut client, server, secrets) = handshake(&rustls::version::TLS13).await;
        let mut offloaded = offload(server, secrets).await;
        Arc::get_mut(&mut offloaded.session).unwrap().limit = 4;
        let mut server = KernelTlsStream::new(offloaded);
        for i in 0..20u8 {
            server.write_all(&[i]).await.unwrap();
            let seq = next_tx_seq(server.tcp.as_raw_fd(), server.session.cipher).unwrap();
            assert!(seq <= 4, "record {seq} sent under one key");
        }
        let mut got = [0u8; 20];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(got.to_vec(), (0..20).collect::<Vec<u8>>());
    }

    /// TLS 1.2 cannot change keys, so the connection ends with close_notify.
    #[tokio::test]
    async fn tls12_closes_at_the_record_limit() {
        if !kernel_has_tls() {
            return;
        }
        let (mut client, server, secrets) = handshake(&rustls::version::TLS12).await;
        let mut offloaded = offload(server, secrets).await;
        Arc::get_mut(&mut offloaded.session).unwrap().limit = 4;
        let mut server = KernelTlsStream::new(offloaded);
        let mut sent = Vec::new();
        let err = loop {
            match server.write_all(&[sent.len() as u8]).await {
                Ok(()) => sent.push(sent.len() as u8),
                Err(err) => break err,
            }
        };
        assert!(err.to_string().contains("confidentiality limit"), "{err}");
        assert!(sent.len() < 4);
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, sent, "the client did not see an orderly close");
    }

    /// Turn the client side into a kernel TLS socket too, so a test can send
    /// it arbitrary records.
    fn client_kernel_socket(client: ClientTls) -> TcpStream {
        let (tcp, conn) = client.into_inner();
        let suite = conn.negotiated_cipher_suite().unwrap();
        let version = match suite {
            SupportedCipherSuite::Tls12(_) => libc::TLS_1_2_VERSION,
            SupportedCipherSuite::Tls13(_) => libc::TLS_1_3_VERSION,
        };
        let (seq, secrets) = conn.dangerous_extract_secrets().unwrap().tx;
        let (cipher, key, iv) = Cipher::of(&secrets).unwrap();
        attach_ulp(tcp.as_raw_fd()).unwrap();
        CryptoInfo::new(version, cipher, key, iv, seq)
            .unwrap()
            .install(tcp.as_raw_fd(), libc::TLS_TX)
            .unwrap();
        tcp
    }

    async fn read_after_record(content_type: u8, payload: &[u8]) -> io::Result<Vec<u8>> {
        let (client, server, secrets) = handshake(&rustls::version::TLS13).await;
        let mut server = KernelTlsStream::new(offload(server, secrets).await);
        let client = client_kernel_socket(client);
        send_record(client.as_raw_fd(), content_type, payload).unwrap();
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.map(|_| got)
    }

    #[tokio::test]
    async fn close_notify_ends_the_stream() {
        if !kernel_has_tls() {
            return;
        }
        let got = read_after_record(CONTENT_ALERT, &[ALERT_WARNING, ALERT_CLOSE_NOTIFY])
            .await
            .unwrap();
        assert!(got.is_empty());
    }

    #[tokio::test]
    async fn a_fatal_alert_fails_the_stream() {
        if !kernel_has_tls() {
            return;
        }
        // handshake_failure
        let err = read_after_record(CONTENT_ALERT, &[2, 40])
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted, "{err}");
    }

    #[tokio::test]
    async fn an_unexpected_handshake_message_fails_the_stream() {
        if !kernel_has_tls() {
            return;
        }
        // A KeyUpdate with an invalid request value.
        let err = read_after_record(CONTENT_HANDSHAKE, &[HANDSHAKE_KEY_UPDATE, 0, 0, 1, 7])
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
    }

    #[test]
    fn expand_label_matches_rfc8448() {
        // RFC 8448 section 3: the server's first application traffic secret
        // and the write key and IV it yields for TLS_AES_128_GCM_SHA256.
        let hex = |s: &str| {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect::<Vec<u8>>()
        };
        let SupportedCipherSuite::Tls13(suite) =
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        else {
            unreachable!()
        };
        let secret = OkmBlock::new(&hex(
            "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643",
        ));
        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        expand_label(suite.hkdf_provider, &secret, b"key", &mut key);
        expand_label(suite.hkdf_provider, &secret, b"iv", &mut iv);
        assert_eq!(key.to_vec(), hex("9f02283b6c9c07efc26bb9f2ac92e356"));
        assert_eq!(iv.to_vec(), hex("cf782b88dd83549aadf1e984"));
    }
}
