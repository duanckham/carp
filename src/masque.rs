use crate::capsule::{self, Capsule};
use crate::cloudflare::{CONNECT_AUTHORITY, L4_CONNECT_SNI};
use crate::h2::H2Connection;
use crate::h3::{H3Connection, H3Stream};
use crate::hooks;
use crate::keys::Identity;
use crate::varint;
use crate::Result;
use bytes::{Buf, Bytes, BytesMut};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

pub const CONNECT_IP_PROTOCOL: &str = "cf-connect-ip";
const L4_DIAL_ATTEMPTS: usize = 2;
const L4_DIAL_TIMEOUT: Duration = Duration::from_secs(15);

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

    pub async fn recv_packet(&self) -> Result<Vec<u8>> {
        loop {
            let datagram = self.h3.read_datagram().await?;
            if let Some(packet) = strip_datagram_prefix(&datagram, self.quarter, 0) {
                return Ok(packet);
            }
        }
    }

    pub async fn next_capsule(&mut self) -> Result<Option<Capsule>> {
        loop {
            if let Some((capsule, used)) = capsule::decode(&self.capsule_buf) {
                self.capsule_buf.advance(used);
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

    pub async fn recv_packet(&self) -> Result<Vec<u8>> {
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
            if let Some((capsule, used)) = capsule::decode(&self.buffer) {
                self.buffer.advance(used);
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

    pub async fn recv_packet(&self) -> Result<Vec<u8>> {
        match self {
            Self::H3(datagrams) => datagrams.recv_packet().await,
            Self::H2(connection) => connection.recv_packet().await,
            #[cfg(test)]
            Self::Test(transport) => transport
                .incoming
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| "test transport closed".into()),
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

    pub(crate) fn take_sent(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.sent.lock().unwrap())
    }

    pub(crate) fn inject(&self, packet: Vec<u8>) {
        let _ = self._injector.send(packet);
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

pub fn strip_datagram_prefix(datagram: &[u8], quarter: u64, context_id: u64) -> Option<Vec<u8>> {
    let (stream, stream_len) = varint::get(datagram).ok()?;
    let (context, context_len) = varint::get(&datagram[stream_len..]).ok()?;
    if stream != quarter || context != context_id {
        return None;
    }
    Some(datagram[stream_len + context_len..].to_vec())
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

impl L4Writer {
    pub async fn write_all(&mut self, data: &[u8]) -> Result<()> {
        self.write.send_data(data).await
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
        let h3 = build_l4(
            identity,
            sni,
            endpoint,
            pinned.clone(),
            keepalive,
            initial_packet_size,
        )
        .await?;
        start_tunnel_lifecycle(&hooks, endpoint, &h3);
        Ok(Self {
            identity: identity.clone(),
            sni: sni.to_string(),
            endpoint,
            pinned,
            keepalive,
            initial_packet_size,
            hooks,
            h3: tokio::sync::Mutex::new(Some(Arc::new(h3))),
        })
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

    async fn invalidate(&self) {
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut local_buf = vec![0u8; 32 * 1024];
    let mut remote_buf = vec![0u8; 32 * 1024];
    let mut tcp_open = true;
    let mut stream_open = true;
    loop {
        if !tcp_open && !stream_open {
            break;
        }
        tokio::select! {
            read = tcp.read(&mut local_buf), if tcp_open => {
                let n = read?;
                if n == 0 {
                    tcp_open = false;
                    let _ = stream.shutdown().await;
                } else {
                    stream.write_all(&local_buf[..n]).await?;
                }
            }
            read = stream.read(&mut remote_buf), if stream_open => {
                let n = read?;
                if n == 0 {
                    stream_open = false;
                    let _ = tcp.shutdown().await;
                } else {
                    tcp.write_all(&remote_buf[..n]).await?;
                }
            }
        }
    }
    let _ = tcp.shutdown().await;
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
        assert_eq!(
            strip_datagram_prefix(&payload, 3, 0).unwrap(),
            b"packet".to_vec()
        );
        assert!(strip_datagram_prefix(&payload, 4, 0).is_none());
        assert!(strip_datagram_prefix(&payload, 3, 1).is_none());
    }
}
