use crate::buffer::BufferPool;
use crate::capsule::{self, Capsule};
use crate::cloudflare::{CONNECT_AUTHORITY, L4_CONNECT_SNI};
use crate::h2::H2Connection;
use crate::h3::{H3Connection, H3Stream};
use crate::hooks;
use crate::keys::Identity;
use crate::varint;
use crate::Result;
use bytes::{Bytes, BytesMut};
use futures_util::task::AtomicWaker;
use futures_util::{stream::FuturesUnordered, StreamExt};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

pub const CONNECT_IP_PROTOCOL: &str = "cf-connect-ip";
const L4_DIAL_ATTEMPTS: usize = 2;
const L4_DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const MASQUE_H2_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const MASQUE_H3_DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const L4_IO_READ_QUEUE: usize = 16;
const L4_IO_WRITE_HIGH_WATER: usize = 512 * 1024;
const L4_WRITE_BATCH: usize = 16;

fn l4_relay_pool() -> &'static Arc<BufferPool> {
    static POOL: OnceLock<Arc<BufferPool>> = OnceLock::new();
    POOL.get_or_init(|| BufferPool::new(256, 32 * 1024))
}

#[derive(Default)]
pub struct TransportHealth {
    failures: AtomicU32,
    retry_primary_at: Mutex<Option<std::time::Instant>>,
}

pub struct DialOptions<'a> {
    pub identity: &'a Identity,
    pub server_name: &'a str,
    pub pinned: Option<Vec<u8>>,
    pub keepalive: Duration,
    pub initial_packet_size: u16,
    pub http2: bool,
}

impl TransportHealth {
    fn should_try_primary(&self) -> bool {
        let now = std::time::Instant::now();
        self.retry_primary_at
            .lock()
            .map(|retry| retry.is_none_or(|deadline| deadline <= now))
            .unwrap_or(true)
    }

    fn primary_succeeded(&self) {
        self.failures.store(0, Ordering::Relaxed);
        if let Ok(mut retry) = self.retry_primary_at.lock() {
            *retry = None;
        }
    }

    fn primary_failed(&self) {
        let failures = self.failures.fetch_add(1, Ordering::Relaxed);
        let backoff = transport_backoff(failures);
        if let Ok(mut retry) = self.retry_primary_at.lock() {
            *retry = Some(std::time::Instant::now() + backoff);
        }
    }
}

fn transport_backoff(failures: u32) -> Duration {
    match failures {
        0 => Duration::from_secs(5),
        1 => Duration::from_secs(15),
        _ => Duration::from_secs(60),
    }
}

fn masque_dial_timeout(http2: bool) -> Duration {
    if http2 {
        MASQUE_H2_DIAL_TIMEOUT
    } else {
        MASQUE_H3_DIAL_TIMEOUT
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HookScope {
    #[default]
    Stream,
    Tunnel,
}

#[derive(Clone, Default)]
pub struct ProxyHooks {
    pub on_connect: String,
    pub on_disconnect: String,
    pub env: Vec<(String, String)>,
    pub scope: HookScope,
}

pub struct ConnectIp {
    h3: Arc<H3Connection>,
    stream: H3Stream,
    quarter: u64,
    capsule_buf: BytesMut,
}

impl ConnectIp {
    pub async fn dial(
        identity: &Identity,
        server_name: &str,
        pinned: Option<Vec<u8>>,
        endpoint: SocketAddr,
        keepalive: Duration,
        initial_packet_size: u16,
    ) -> Result<Self> {
        let mut last_error = None;
        for attempt in 0..2 {
            match Self::dial_once(
                identity,
                server_name,
                pinned.clone(),
                endpoint,
                keepalive,
                initial_packet_size,
            )
            .await
            {
                Ok(tunnel) => return Ok(tunnel),
                Err(err) => {
                    let retry = attempt == 0 && is_protocol_violation(err.as_ref());
                    last_error = Some(err);
                    if !retry {
                        break;
                    }
                    crate::log_warn!(
                        "HTTP/3 connection ended with a protocol violation; retrying once"
                    );
                }
            }
        }
        Err(last_error.unwrap_or_else(|| "CONNECT-IP dial failed".into()))
    }

    async fn dial_once(
        identity: &Identity,
        server_name: &str,
        pinned: Option<Vec<u8>>,
        endpoint: SocketAddr,
        keepalive: Duration,
        initial_packet_size: u16,
    ) -> Result<Self> {
        let tls = identity.tls_config(pinned, server_name)?;
        let h3 = Arc::new(
            H3Connection::connect(endpoint, server_name, tls, keepalive, initial_packet_size)
                .await?,
        );
        let mut stream = h3.open_request().await?;
        stream
            .send_headers(&crate::h3::connect_ip_fields(
                CONNECT_AUTHORITY,
                "/",
                CONNECT_IP_PROTOCOL,
            ))
            .await?;
        let status = stream.response_status().await?;
        if status != 200 {
            return Err(format!("CONNECT-IP rejected with HTTP status {status}").into());
        }
        let quarter = stream.quarter_stream_id();
        Ok(Self {
            h3,
            stream,
            quarter,
            capsule_buf: BytesMut::new(),
        })
    }

    pub fn h3(&self) -> &Arc<H3Connection> {
        &self.h3
    }

    pub fn max_datagram_size(&self) -> usize {
        self.h3.max_datagram_size().unwrap_or(1200)
    }

    pub fn max_packet_size(&self) -> usize {
        self.max_datagram_size()
            .saturating_sub(varint::encoded_len(self.quarter) + 1)
    }

    pub fn send_packet(&self, packet: &[u8]) -> Result<()> {
        let mut buf = Vec::with_capacity(packet.len() + 10);
        varint::put(&mut buf, self.quarter);
        varint::put(&mut buf, 0);
        buf.extend_from_slice(packet);
        if buf.len() > self.max_datagram_size() {
            return Err(format!(
                "packet of {} bytes exceeds tunnel datagram limit",
                buf.len()
            )
            .into());
        }
        self.h3.send_datagram(Bytes::from(buf))?;
        Ok(())
    }

    pub async fn recv_packet(&self) -> Result<Bytes> {
        loop {
            let datagram = self.h3.read_datagram().await?;
            if let Some(packet) = strip_datagram_prefix(&datagram, self.quarter, 0) {
                return Ok(packet);
            }
        }
    }

    pub async fn next_capsule(&mut self) -> Result<Option<Capsule>> {
        loop {
            if let Some(capsule) = capsule::decode_owned(&mut self.capsule_buf) {
                return Ok(Some(capsule));
            }
            match self.stream.read_data().await? {
                Some(data) => self.capsule_buf.extend_from_slice(&data),
                None => return Ok(None),
            }
        }
    }

    pub async fn read_stream(&mut self) -> Result<Option<Bytes>> {
        self.stream.read_data().await
    }

    pub fn close(&self) {
        self.h3.close("closed");
    }

    pub fn split(self) -> (IpDatagrams, CapsuleReader) {
        (
            IpDatagrams {
                h3: self.h3,
                quarter: self.quarter,
            },
            CapsuleReader {
                stream: self.stream,
                buffer: self.capsule_buf,
            },
        )
    }
}

fn is_protocol_violation(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut source = Some(err);
    while let Some(error) = source {
        if let Some(quinn::ConnectionError::TransportError(transport)) =
            error.downcast_ref::<quinn::ConnectionError>()
        {
            if transport.code == quinn::TransportErrorCode::PROTOCOL_VIOLATION {
                return true;
            }
        }
        source = error.source();
    }
    let text = err.to_string().to_ascii_lowercase();
    text.contains("protocol_violation") || text.contains("protocol violation")
}

pub struct IpDatagrams {
    h3: Arc<H3Connection>,
    quarter: u64,
}

impl IpDatagrams {
    pub fn max_datagram_size(&self) -> usize {
        self.h3.max_datagram_size().unwrap_or(1200)
    }

    pub fn max_packet_size(&self) -> usize {
        self.max_datagram_size()
            .saturating_sub(varint::encoded_len(self.quarter) + 1)
    }

    pub fn send_packet(&self, packet: &[u8]) -> Result<()> {
        let mut buf = Vec::with_capacity(packet.len() + 10);
        varint::put(&mut buf, self.quarter);
        varint::put(&mut buf, 0);
        buf.extend_from_slice(packet);
        if buf.len() > self.max_datagram_size() {
            return Err(format!(
                "packet of {} bytes exceeds tunnel datagram limit",
                buf.len()
            )
            .into());
        }
        self.h3.send_datagram(Bytes::from(buf))?;
        Ok(())
    }

    pub async fn recv_packet(&self) -> Result<Bytes> {
        loop {
            let datagram = self.h3.read_datagram().await?;
            if let Some(packet) = strip_datagram_prefix(&datagram, self.quarter, 0) {
                return Ok(packet);
            }
        }
    }

    pub fn close(&self) {
        self.h3.close("closed");
    }
}

pub struct CapsuleReader {
    stream: H3Stream,
    buffer: BytesMut,
}

impl CapsuleReader {
    pub async fn next_capsule(&mut self) -> Result<Option<Capsule>> {
        loop {
            if let Some(capsule) = capsule::decode_owned(&mut self.buffer) {
                return Ok(Some(capsule));
            }
            match self.stream.read_data().await? {
                Some(data) => self.buffer.extend_from_slice(&data),
                None => return Ok(None),
            }
        }
    }
}

pub enum IpConnection {
    H3(ConnectIp),
    H2(Arc<H2Connection>),
}

impl IpConnection {
    pub async fn dial(
        identity: &Identity,
        server_name: &str,
        pinned: Option<Vec<u8>>,
        endpoint: SocketAddr,
        keepalive: Duration,
        initial_packet_size: u16,
    ) -> Result<Self> {
        Ok(Self::H3(
            ConnectIp::dial(
                identity,
                server_name,
                pinned,
                endpoint,
                keepalive,
                initial_packet_size,
            )
            .await?,
        ))
    }

    pub async fn dial_h2(
        identity: &Identity,
        server_name: &str,
        pinned: Option<Vec<u8>>,
        endpoint: SocketAddr,
    ) -> Result<Self> {
        let tls = identity.tls_config_h2(pinned, server_name)?;
        let connection = Arc::new(H2Connection::connect(endpoint, server_name, tls).await?);
        Ok(Self::H2(connection))
    }

    pub async fn dial_with_mode(
        identity: &Identity,
        server_name: &str,
        pinned: Option<Vec<u8>>,
        endpoint: SocketAddr,
        keepalive: Duration,
        initial_packet_size: u16,
        http2: bool,
    ) -> Result<Self> {
        if http2 {
            Self::dial_h2(identity, server_name, pinned, endpoint).await
        } else {
            Self::dial(
                identity,
                server_name,
                pinned,
                endpoint,
                keepalive,
                initial_packet_size,
            )
            .await
        }
    }

    pub async fn dial_with_mode_multi(
        identity: &Identity,
        server_name: &str,
        pinned: Option<Vec<u8>>,
        endpoints: &[SocketAddr],
        keepalive: Duration,
        initial_packet_size: u16,
        http2: bool,
    ) -> Result<Self> {
        if endpoints.is_empty() {
            return Err("no MASQUE endpoints configured".into());
        }
        if endpoints.len() == 1 {
            return Self::dial_with_mode(
                identity,
                server_name,
                pinned,
                endpoints[0],
                keepalive,
                initial_packet_size,
                http2,
            )
            .await;
        }
        let mut pending = FuturesUnordered::new();
        for endpoint in endpoints {
            let identity = identity.clone();
            let pinned = pinned.clone();
            let endpoint = *endpoint;
            pending.push(async move {
                let result = if http2 {
                    Self::dial_h2(&identity, server_name, pinned, endpoint).await
                } else {
                    Self::dial(
                        &identity,
                        server_name,
                        pinned,
                        endpoint,
                        keepalive,
                        initial_packet_size,
                    )
                    .await
                };
                (endpoint, result)
            });
        }
        let mut last_error = None;
        while let Some((endpoint, result)) = pending.next().await {
            match result {
                Ok(connection) => {
                    crate::log_info!("MASQUE endpoint selected: {endpoint}");
                    return Ok(connection);
                }
                Err(err) => {
                    crate::log_warn!("MASQUE endpoint {endpoint} failed: {err}");
                    last_error = Some(err);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| "MASQUE endpoint race failed".into()))
    }

    pub async fn dial_with_fallback(
        options: DialOptions<'_>,
        primary: &[SocketAddr],
        fallback: &[SocketAddr],
        health: &TransportHealth,
    ) -> Result<Self> {
        let try_primary = health.should_try_primary();
        let primary_error = if try_primary {
            let timeout = masque_dial_timeout(options.http2);
            let primary_result = tokio::time::timeout(
                timeout,
                Self::dial_with_mode_multi(
                    options.identity,
                    options.server_name,
                    options.pinned.clone(),
                    primary,
                    options.keepalive,
                    options.initial_packet_size,
                    options.http2,
                ),
            )
            .await;
            match primary_result {
                Ok(Ok(connection)) => {
                    health.primary_succeeded();
                    return Ok(connection);
                }
                Ok(Err(err)) => {
                    health.primary_failed();
                    err
                }
                Err(_) => {
                    health.primary_failed();
                    format!(
                        "{} transport timed out after {}s",
                        if options.http2 { "HTTP/2" } else { "HTTP/3" },
                        timeout.as_secs()
                    )
                    .into()
                }
            }
        } else {
            format!(
                "{} transport is cooling down",
                if options.http2 { "HTTP/2" } else { "HTTP/3" }
            )
            .into()
        };
        if !fallback.is_empty() {
            let timeout = masque_dial_timeout(!options.http2);
            if try_primary {
                crate::log_warn!(
                    "MASQUE {} transport failed: {primary_error}; trying {} fallback",
                    if options.http2 { "HTTP/2" } else { "HTTP/3" },
                    if options.http2 { "HTTP/3" } else { "HTTP/2" }
                );
            }
            tokio::time::timeout(
                timeout,
                Self::dial_with_mode_multi(
                    options.identity,
                    options.server_name,
                    options.pinned,
                    fallback,
                    options.keepalive,
                    options.initial_packet_size,
                    !options.http2,
                ),
            )
            .await
            .map_err(|_| {
                format!(
                    "{} fallback transport timed out after {}s",
                    if options.http2 { "HTTP/3" } else { "HTTP/2" },
                    timeout.as_secs()
                )
            })?
        } else {
            Err(primary_error)
        }
    }

    pub fn split(self) -> (DatagramTransport, CapsuleTransport) {
        match self {
            Self::H3(tunnel) => {
                let (datagrams, capsules) = tunnel.split();
                (
                    DatagramTransport::H3(Arc::new(datagrams)),
                    CapsuleTransport::H3(capsules),
                )
            }
            Self::H2(connection) => (
                DatagramTransport::H2(connection.clone()),
                CapsuleTransport::H2(connection),
            ),
        }
    }

    pub fn close(&self) {
        match self {
            Self::H3(tunnel) => tunnel.close(),
            Self::H2(connection) => connection.close("closed"),
        }
    }
}

pub enum DatagramTransport {
    H3(Arc<IpDatagrams>),
    H2(Arc<H2Connection>),
    #[cfg(test)]
    Test(Arc<TestTransport>),
}

impl DatagramTransport {
    pub fn max_packet_size(&self) -> usize {
        match self {
            Self::H3(datagrams) => datagrams.max_packet_size(),
            Self::H2(connection) => connection.max_packet_size(),
            #[cfg(test)]
            Self::Test(transport) => transport.max_packet_size,
        }
    }

    pub fn send_packet(&self, packet: &[u8]) -> Result<()> {
        match self {
            Self::H3(datagrams) => datagrams.send_packet(packet),
            Self::H2(connection) => connection.send_packet(packet),
            #[cfg(test)]
            Self::Test(transport) => {
                transport
                    .sent
                    .lock()
                    .map_err(|_| "test transport lock poisoned")?
                    .push(packet.to_vec());
                Ok(())
            }
        }
    }

    pub async fn recv_packet(&self) -> Result<Bytes> {
        match self {
            Self::H3(datagrams) => datagrams.recv_packet().await,
            Self::H2(connection) => connection.recv_packet().await,
            #[cfg(test)]
            Self::Test(transport) => Ok(Bytes::from(
                transport
                    .incoming
                    .lock()
                    .await
                    .recv()
                    .await
                    .ok_or("test transport closed")?,
            )),
        }
    }

    pub fn close(&self) {
        match self {
            Self::H3(datagrams) => datagrams.close(),
            Self::H2(connection) => connection.close("closed"),
            #[cfg(test)]
            Self::Test(transport) => {
                if let Ok(mut incoming) = transport.incoming.try_lock() {
                    incoming.close();
                }
            }
        }
    }
}

#[cfg(test)]
pub struct TestTransport {
    max_packet_size: usize,
    sent: std::sync::Mutex<Vec<Vec<u8>>>,
    incoming: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>>,
    _injector: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
}

#[cfg(test)]
impl TestTransport {
    pub(crate) fn new(max_packet_size: usize) -> Arc<Self> {
        let (injector, incoming) = tokio::sync::mpsc::unbounded_channel();
        Arc::new(Self {
            max_packet_size,
            sent: std::sync::Mutex::new(Vec::new()),
            incoming: tokio::sync::Mutex::new(incoming),
            _injector: injector,
        })
    }
}

pub enum CapsuleTransport {
    H3(CapsuleReader),
    H2(Arc<H2Connection>),
}

impl CapsuleTransport {
    pub async fn next_capsule(&mut self) -> Result<Option<Capsule>> {
        match self {
            Self::H3(reader) => reader.next_capsule().await,
            Self::H2(connection) => connection.next_capsule().await,
        }
    }
}

pub fn strip_datagram_prefix(datagram: &Bytes, quarter: u64, context_id: u64) -> Option<Bytes> {
    let (stream, stream_len) = varint::get(datagram).ok()?;
    let (context, context_len) = varint::get(&datagram[stream_len..]).ok()?;
    if stream != quarter || context != context_id {
        return None;
    }
    Some(datagram.slice(stream_len + context_len..))
}

struct StreamHook {
    hooks: ProxyHooks,
    target: String,
    endpoint: SocketAddr,
}

#[derive(Default)]
struct HookGuard(Option<StreamHook>);

impl Drop for HookGuard {
    fn drop(&mut self) {
        if let Some(hook) = self.0.take() {
            run_stream_hook(&hook.hooks, "disconnect", &hook.target, hook.endpoint);
        }
    }
}

pub struct L4Stream {
    _h3: Arc<H3Connection>,
    stream: H3Stream,
    hook: Arc<HookGuard>,
}

impl L4Stream {
    pub async fn dial(
        identity: &Identity,
        endpoint: SocketAddr,
        target: &str,
        keepalive: Duration,
        initial_packet_size: u16,
    ) -> Result<Self> {
        let proxy =
            Proxy::connect(identity, endpoint, None, keepalive, initial_packet_size).await?;
        proxy.dial(target).await
    }

    pub async fn dial_on(h3: Arc<H3Connection>, target: &str) -> Result<Self> {
        let mut stream = h3.open_request().await?;
        stream
            .send_headers(&[
                (":method", "CONNECT"),
                (":scheme", "https"),
                (":authority", target),
                (":path", "/"),
            ])
            .await?;
        let status = stream.response_status().await?;
        if (200..300).contains(&status) {
            return Ok(Self {
                _h3: h3,
                stream,
                hook: Arc::new(HookGuard::default()),
            });
        }

        // RFC 9114 omits :scheme and :path from CONNECT. Retry in the
        // standards-compliant shape if the service rejects the URL form.
        let mut stream = h3.open_request().await?;
        stream
            .send_headers(&crate::h3::connect_fields(target))
            .await?;
        let status = stream.response_status().await?;
        if (200..300).contains(&status) {
            return Ok(Self {
                _h3: h3,
                stream,
                hook: Arc::new(HookGuard::default()),
            });
        }
        Err(format!("CONNECT to {target} rejected with HTTP status {status}").into())
    }

    pub async fn write_all(&mut self, data: &[u8]) -> Result<()> {
        self.stream.send_data(data).await
    }

    pub async fn read(&mut self) -> Result<Option<Bytes>> {
        self.stream.read_data().await
    }

    pub fn finish(&mut self) {
        let _ = self.stream.finish();
    }

    pub fn split(self) -> (L4Reader, L4Writer) {
        let (read, write) = self.stream.split();
        (
            L4Reader {
                _h3: self._h3.clone(),
                read,
                _hook: self.hook.clone(),
            },
            L4Writer {
                _h3: self._h3,
                write,
                _hook: self.hook,
            },
        )
    }

    pub fn reset(&mut self) {
        self.stream.reset(0);
    }
}

pub struct L4Reader {
    _h3: Arc<H3Connection>,
    read: crate::h3::H3ReadHalf,
    _hook: Arc<HookGuard>,
}

impl L4Reader {
    pub async fn read(&mut self) -> Result<Option<Bytes>> {
        self.read.read_data().await
    }
}

pub struct L4Writer {
    _h3: Arc<H3Connection>,
    write: crate::h3::H3WriteHalf,
    _hook: Arc<HookGuard>,
}

struct L4WriteState {
    queued: AtomicUsize,
    closed: AtomicBool,
    waker: AtomicWaker,
}

impl Default for L4WriteState {
    fn default() -> Self {
        Self {
            queued: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            waker: AtomicWaker::new(),
        }
    }
}

enum L4WriteMessage {
    Data(Bytes),
    Close,
}

pub(crate) struct L4AsyncRead {
    read: mpsc::Receiver<Bytes>,
    read_buf: Bytes,
}

impl L4AsyncRead {
    pub(crate) async fn read_bytes(&mut self) -> std::io::Result<Option<Bytes>> {
        if !self.read_buf.is_empty() {
            return Ok(Some(std::mem::take(&mut self.read_buf)));
        }
        Ok(self.read.recv().await)
    }

    fn poll_read_impl(
        &mut self,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        loop {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if !self.read_buf.is_empty() {
                let length = buf.remaining().min(self.read_buf.len());
                buf.put_slice(&self.read_buf[..length]);
                self.read_buf = self.read_buf.slice(length..);
                return Poll::Ready(Ok(()));
            }
            match self.read.poll_recv(cx) {
                Poll::Ready(Some(bytes)) => {
                    if bytes.is_empty() {
                        continue;
                    }
                    self.read_buf = bytes;
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncRead for L4AsyncRead {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.poll_read_impl(cx, buf)
    }
}

pub(crate) struct L4WriteHandle {
    write: mpsc::UnboundedSender<L4WriteMessage>,
    state: Arc<L4WriteState>,
    shutdown_sent: bool,
}

impl L4WriteHandle {
    pub(crate) async fn write_bytes(&mut self, bytes: Bytes) -> std::io::Result<()> {
        std::future::poll_fn(|cx| self.poll_write_owned(cx, &bytes)).await
    }

    pub(crate) async fn shutdown(&mut self) -> std::io::Result<()> {
        std::future::poll_fn(|cx| self.poll_shutdown_impl(cx)).await
    }

    fn poll_write_owned(
        &mut self,
        cx: &mut std::task::Context<'_>,
        bytes: &Bytes,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        if self.shutdown_sent {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "L4 stream is shut down",
            )));
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(()));
        }
        if self.state.queued.load(Ordering::Relaxed) >= L4_IO_WRITE_HIGH_WATER {
            self.state.waker.register(cx.waker());
            if self.state.queued.load(Ordering::Relaxed) >= L4_IO_WRITE_HIGH_WATER {
                return Poll::Pending;
            }
        }
        let length = bytes.len();
        self.state.queued.fetch_add(length, Ordering::Relaxed);
        if self
            .write
            .send(L4WriteMessage::Data(bytes.clone()))
            .is_err()
        {
            self.state.queued.fetch_sub(length, Ordering::Relaxed);
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "L4 stream writer is closed",
            )));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_write_copy(
        &mut self,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::task::Poll;
        if self.shutdown_sent {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "L4 stream is shut down",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.state.queued.load(Ordering::Relaxed) >= L4_IO_WRITE_HIGH_WATER {
            self.state.waker.register(cx.waker());
            if self.state.queued.load(Ordering::Relaxed) >= L4_IO_WRITE_HIGH_WATER {
                return Poll::Pending;
            }
        }
        let bytes = Bytes::copy_from_slice(buf);
        let length = bytes.len();
        self.state.queued.fetch_add(length, Ordering::Relaxed);
        if self.write.send(L4WriteMessage::Data(bytes)).is_err() {
            self.state.queued.fetch_sub(length, Ordering::Relaxed);
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "L4 stream writer is closed",
            )));
        }
        Poll::Ready(Ok(length))
    }

    fn poll_flush_impl(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        if self.state.queued.load(Ordering::Relaxed) == 0 {
            return Poll::Ready(Ok(()));
        }
        self.state.waker.register(cx.waker());
        if self.state.queued.load(Ordering::Relaxed) == 0 {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    fn poll_shutdown_impl(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        if !self.shutdown_sent {
            self.shutdown_sent = true;
            let _ = self.write.send(L4WriteMessage::Close);
        }
        if self.state.closed.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        self.state.waker.register(cx.waker());
        if self.state.closed.load(Ordering::Acquire) {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

impl AsyncWrite for L4WriteHandle {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.poll_write_copy(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.poll_flush_impl(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.poll_shutdown_impl(cx)
    }
}

impl Drop for L4WriteHandle {
    fn drop(&mut self) {
        if !self.shutdown_sent {
            let _ = self.write.send(L4WriteMessage::Close);
        }
    }
}

pub struct L4AsyncStream {
    read: L4AsyncRead,
    write: L4WriteHandle,
}

impl L4AsyncStream {
    pub async fn write_bytes(&mut self, bytes: Bytes) -> std::io::Result<()> {
        self.write.write_bytes(bytes).await
    }

    pub async fn read_bytes(&mut self) -> std::io::Result<Option<Bytes>> {
        self.read.read_bytes().await
    }

    pub(crate) fn split(&mut self) -> (&mut L4AsyncRead, &mut L4WriteHandle) {
        (&mut self.read, &mut self.write)
    }
}

impl L4Stream {
    pub fn into_async_stream(self) -> L4AsyncStream {
        let (reader, writer) = self.split();
        let (read_tx, read_rx) = mpsc::channel(L4_IO_READ_QUEUE);
        tokio::spawn(async move {
            let mut reader = reader;
            loop {
                match reader.read().await {
                    Ok(Some(bytes)) if !bytes.is_empty() => {
                        if read_tx.send(bytes).await.is_err() {
                            break;
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                }
            }
        });

        let (write_tx, mut write_rx) = mpsc::unbounded_channel();
        let write_state = Arc::new(L4WriteState::default());
        let writer_state = write_state.clone();
        tokio::spawn(async move {
            let mut writer = writer;
            let mut batch = Vec::with_capacity(L4_WRITE_BATCH);
            while let Some(message) = write_rx.recv().await {
                match message {
                    L4WriteMessage::Data(first) => {
                        batch.clear();
                        let mut total = first.len();
                        batch.push(first);
                        let mut close = false;
                        while batch.len() < L4_WRITE_BATCH {
                            match write_rx.try_recv() {
                                Ok(L4WriteMessage::Data(bytes)) => {
                                    total += bytes.len();
                                    batch.push(bytes);
                                }
                                Ok(L4WriteMessage::Close) => {
                                    close = true;
                                    break;
                                }
                                Err(mpsc::error::TryRecvError::Empty) => break,
                                Err(mpsc::error::TryRecvError::Disconnected) => {
                                    close = true;
                                    break;
                                }
                            }
                        }
                        let result = writer.write_batch(&mut batch).await;
                        writer_state.queued.fetch_sub(total, Ordering::Relaxed);
                        writer_state.waker.wake();
                        if result.is_err() {
                            break;
                        }
                        if close {
                            writer.finish();
                            break;
                        }
                    }
                    L4WriteMessage::Close => {
                        writer.finish();
                        break;
                    }
                }
            }
            writer.finish();
            writer_state.queued.store(0, Ordering::Relaxed);
            writer_state.closed.store(true, Ordering::Release);
            writer_state.waker.wake();
        });

        L4AsyncStream {
            read: L4AsyncRead {
                read: read_rx,
                read_buf: Bytes::new(),
            },
            write: L4WriteHandle {
                write: write_tx,
                state: write_state,
                shutdown_sent: false,
            },
        }
    }
}

impl AsyncRead for L4AsyncStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.read.poll_read_impl(cx, buf)
    }
}

impl AsyncWrite for L4AsyncStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.get_mut().write.poll_write_copy(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.get_mut().write.poll_flush_impl(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.get_mut().write.poll_shutdown_impl(cx)
    }
}

impl L4Writer {
    pub async fn write_all(&mut self, data: &[u8]) -> Result<()> {
        self.write.send_data(data).await
    }

    pub async fn write_bytes(&mut self, data: Bytes) -> Result<()> {
        self.write.send_bytes(data).await
    }

    pub async fn write_batch(&mut self, data: &mut [Bytes]) -> Result<()> {
        self.write.send_data_batch(data).await
    }

    pub fn finish(&mut self) {
        let _ = self.write.finish();
    }
}

pub struct Proxy {
    identity: Identity,
    sni: String,
    endpoint: SocketAddr,
    pinned: Option<Vec<u8>>,
    keepalive: Duration,
    initial_packet_size: u16,
    hooks: ProxyHooks,
    h3: tokio::sync::Mutex<Option<Arc<H3Connection>>>,
}

impl Proxy {
    pub async fn connect(
        identity: &Identity,
        endpoint: SocketAddr,
        pinned: Option<Vec<u8>>,
        keepalive: Duration,
        initial_packet_size: u16,
    ) -> Result<Self> {
        Self::connect_with_hooks(
            identity,
            endpoint,
            pinned,
            keepalive,
            initial_packet_size,
            ProxyHooks::default(),
        )
        .await
    }

    pub async fn connect_with_hooks(
        identity: &Identity,
        endpoint: SocketAddr,
        pinned: Option<Vec<u8>>,
        keepalive: Duration,
        initial_packet_size: u16,
        hooks: ProxyHooks,
    ) -> Result<Self> {
        Self::connect_with_hooks_and_sni(
            identity,
            endpoint,
            pinned,
            keepalive,
            initial_packet_size,
            hooks,
            L4_CONNECT_SNI,
        )
        .await
    }

    pub async fn connect_with_hooks_and_sni(
        identity: &Identity,
        endpoint: SocketAddr,
        pinned: Option<Vec<u8>>,
        keepalive: Duration,
        initial_packet_size: u16,
        hooks: ProxyHooks,
        sni: &str,
    ) -> Result<Self> {
        let proxy = Self::lazy(
            identity,
            endpoint,
            pinned,
            keepalive,
            initial_packet_size,
            hooks,
            sni,
        );
        proxy.connection().await?;
        Ok(proxy)
    }

    pub fn lazy(
        identity: &Identity,
        endpoint: SocketAddr,
        pinned: Option<Vec<u8>>,
        keepalive: Duration,
        initial_packet_size: u16,
        hooks: ProxyHooks,
        sni: &str,
    ) -> Self {
        Self {
            identity: identity.clone(),
            sni: sni.to_string(),
            endpoint,
            pinned,
            keepalive,
            initial_packet_size,
            hooks,
            h3: tokio::sync::Mutex::new(None),
        }
    }

    async fn connection(&self) -> Result<Arc<H3Connection>> {
        let mut guard = self.h3.lock().await;
        if let Some(h3) = guard.as_ref() {
            if !h3.is_closed() {
                return Ok(h3.clone());
            }
        }
        let h3 = Arc::new(
            build_l4(
                &self.identity,
                &self.sni,
                self.endpoint,
                self.pinned.clone(),
                self.keepalive,
                self.initial_packet_size,
            )
            .await?,
        );
        start_tunnel_lifecycle(&self.hooks, self.endpoint, &h3);
        *guard = Some(h3.clone());
        Ok(h3)
    }

    async fn discard(&self, expected: &Arc<H3Connection>) {
        let mut guard = self.h3.lock().await;
        if guard
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, expected))
        {
            *guard = None;
        }
    }

    pub async fn invalidate(&self) {
        let mut guard = self.h3.lock().await;
        if let Some(h3) = guard.take() {
            h3.close("L4 CONNECT attempt timed out");
        }
    }

    async fn dial_once(&self, target: &str) -> Result<L4Stream> {
        let h3 = self.connection().await?;
        match L4Stream::dial_on(h3.clone(), target).await {
            Ok(stream) => Ok(stream),
            Err(err) => {
                self.discard(&h3).await;
                Err(err)
            }
        }
    }

    pub async fn dial(&self, target: &str) -> Result<L4Stream> {
        let mut last_error = None;
        let mut stream = None;
        for _ in 0..L4_DIAL_ATTEMPTS {
            match tokio::time::timeout(L4_DIAL_TIMEOUT, self.dial_once(target)).await {
                Ok(Ok(connected)) => {
                    stream = Some(connected);
                    break;
                }
                Ok(Err(err)) => last_error = Some(err),
                Err(_) => {
                    self.invalidate().await;
                    last_error = Some(
                        format!(
                            "CONNECT to {target} timed out after {} seconds",
                            L4_DIAL_TIMEOUT.as_secs()
                        )
                        .into(),
                    )
                }
            }
        }
        let mut stream = stream.ok_or_else(|| {
            last_error.unwrap_or_else(|| format!("CONNECT to {target} failed").into())
        })?;
        if self.hooks.scope == HookScope::Stream {
            run_stream_hook(&self.hooks, "connect", target, self.endpoint);
            stream.hook = Arc::new(HookGuard(Some(StreamHook {
                hooks: self.hooks.clone(),
                target: target.to_string(),
                endpoint: self.endpoint,
            })));
        }
        Ok(stream)
    }
}

fn run_stream_hook(hooks: &ProxyHooks, event: &str, target: &str, endpoint: SocketAddr) {
    if hooks.scope != HookScope::Stream {
        return;
    }
    let path = if event == "connect" {
        &hooks.on_connect
    } else {
        &hooks.on_disconnect
    };
    if path.trim().is_empty() {
        return;
    }
    let mut env = hooks.env.clone();
    env.push(("CARP_TARGET".to_string(), target.to_string()));
    env.push(("CARP_ENDPOINT".to_string(), endpoint.to_string()));
    hooks::run(path, event, &env);
}

fn start_tunnel_lifecycle(hooks: &ProxyHooks, endpoint: SocketAddr, h3: &H3Connection) {
    if hooks.scope != HookScope::Tunnel {
        return;
    }
    run_tunnel_hook(hooks, "connect", endpoint);
    let hooks = hooks.clone();
    let connection = h3.connection().clone();
    tokio::spawn(async move {
        let _ = connection.closed().await;
        run_tunnel_hook(&hooks, "disconnect", endpoint);
    });
}

fn run_tunnel_hook(hooks: &ProxyHooks, event: &str, endpoint: SocketAddr) {
    let path = if event == "connect" {
        &hooks.on_connect
    } else {
        &hooks.on_disconnect
    };
    if path.trim().is_empty() {
        return;
    }
    let mut env = hooks.env.clone();
    env.push(("CARP_ENDPOINT".to_string(), endpoint.to_string()));
    hooks::run(path, event, &env);
}

async fn build_l4(
    identity: &Identity,
    sni: &str,
    endpoint: SocketAddr,
    pinned: Option<Vec<u8>>,
    keepalive: Duration,
    initial_packet_size: u16,
) -> Result<H3Connection> {
    let tls = identity.tls_config(pinned, sni)?;
    H3Connection::connect(endpoint, sni, tls, keepalive, initial_packet_size).await
}

pub async fn relay_stream<S>(tcp: &mut tokio::net::TcpStream, stream: &mut S) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    tokio::io::copy_bidirectional_with_sizes(tcp, stream, 32 * 1024, 32 * 1024).await?;
    Ok(())
}

pub async fn relay_l4_stream(
    tcp: &mut tokio::net::TcpStream,
    stream: &mut L4AsyncStream,
) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let pool = l4_relay_pool();
    let (l4_read, l4_write) = stream.split();
    let (mut tcp_read, mut tcp_write) = tcp.split();
    let local_to_remote = async {
        loop {
            let mut buffer = pool.acquire();
            let read = tcp_read.read_buf(buffer.as_mut_buf()).await?;
            if read == 0 {
                let _ = l4_write.shutdown().await;
                break;
            }
            l4_write.write_bytes(buffer.into_bytes()).await?;
        }
        Ok::<(), std::io::Error>(())
    };
    let remote_to_local = async {
        loop {
            match l4_read.read_bytes().await? {
                Some(data) if !data.is_empty() => tcp_write.write_all(&data).await?,
                Some(_) => {}
                None => {
                    let _ = tcp_write.shutdown().await;
                    break;
                }
            }
        }
        Ok::<(), std::io::Error>(())
    };
    tokio::try_join!(local_to_remote, remote_to_local)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datagram_prefix_is_validated() {
        let mut payload = Vec::new();
        varint::put(&mut payload, 3);
        varint::put(&mut payload, 0);
        payload.extend_from_slice(b"packet");
        let payload = Bytes::from(payload);
        assert_eq!(
            strip_datagram_prefix(&payload, 3, 0).unwrap(),
            Bytes::from_static(b"packet")
        );
        assert!(strip_datagram_prefix(&payload, 4, 0).is_none());
        assert!(strip_datagram_prefix(&payload, 3, 1).is_none());
    }

    #[test]
    fn transport_health_cools_down_and_resets_after_success() {
        assert_eq!(transport_backoff(0), Duration::from_secs(5));
        assert_eq!(transport_backoff(1), Duration::from_secs(15));
        assert_eq!(transport_backoff(2), Duration::from_secs(60));

        let health = TransportHealth::default();
        assert!(health.should_try_primary());
        health.primary_failed();
        assert!(!health.should_try_primary());
        health.primary_succeeded();
        assert!(health.should_try_primary());
    }
}
