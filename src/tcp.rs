use crate::buffer::BufferPool;
use crate::hooks;
use crate::masque::{DatagramTransport, HookScope, L4AsyncStream, Proxy, ProxyHooks};
use crate::portfw::PortMapping;
use crate::udp::{checksum, checksum_parts, Link};
use crate::{log_info, log_warn, Result};
use bytes::{Buf, Bytes, BytesMut};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

const ADVERTISED_WINDOW: u32 = 4 * 1024 * 1024;
const RCV_WSCALE: u8 = 7;
const INITIAL_CWND_PACKETS: u32 = 64;
const MAX_CWND: u32 = 32 * 1024 * 1024;
const INITIAL_RTO: Duration = Duration::from_millis(500);
const MIN_RTO: Duration = Duration::from_millis(200);
const MAX_RTO: Duration = Duration::from_secs(8);
const MAX_BACKED_OFF_RTO: Duration = Duration::from_secs(30);
const DUPACK_THRESHOLD: u8 = 3;
const MAX_SACK_BLOCKS: usize = 8;
const MAX_RETRIES: u8 = 6;
const MAX_IDLE: Duration = Duration::from_secs(600);
const MAX_OUT_OF_ORDER: usize = 1024;
const MAX_OUT_OF_ORDER_BYTES: usize = 4 * 1024 * 1024;

static IP_ID: AtomicU16 = AtomicU16::new(1);

fn tcp_packet_pool() -> &'static Arc<BufferPool> {
    static POOL: OnceLock<Arc<BufferPool>> = OnceLock::new();
    POOL.get_or_init(|| BufferPool::new(512, 2048))
}

fn tcp_local_read_pool() -> &'static Arc<BufferPool> {
    static POOL: OnceLock<Arc<BufferPool>> = OnceLock::new();
    POOL.get_or_init(|| BufferPool::new(128, 16 * 1024))
}

enum NetworkCommand {
    Dial {
        target: String,
        reply: oneshot::Sender<Result<tokio::io::DuplexStream>>,
    },
    Write {
        id: u64,
        data: Bytes,
    },
    CloseWrite {
        id: u64,
    },
    Abort {
        id: u64,
    },
}

pub struct Network {
    commands: mpsc::UnboundedSender<NetworkCommand>,
}

impl Network {
    pub fn start(
        link: Link,
        ipv4: &str,
        ipv6: &str,
        mtu: usize,
        mappings: Vec<PortMapping>,
        hooks: ProxyHooks,
        always_reconnect: bool,
    ) -> Result<Arc<Self>> {
        let local_v4 = ipv4
            .parse::<Ipv4Addr>()
            .ok()
            .filter(|ip| !ip.is_unspecified());
        let local_v6 = ipv6
            .parse::<Ipv6Addr>()
            .ok()
            .filter(|ip| !ip.is_unspecified());
        let listeners = build_listeners(&mappings, local_v4, local_v6)?;
        let (commands, receiver) = mpsc::unbounded_channel();
        let network = Arc::new(Self {
            commands: commands.clone(),
        });
        let actor = Actor {
            link,
            local_v4,
            local_v6,
            mtu,
            listeners,
            hooks,
            always_reconnect,
            commands,
            receiver,
        };
        tokio::spawn(actor.run());
        Ok(network)
    }

    pub async fn dial(&self, target: &str) -> Result<tokio::io::DuplexStream> {
        let (reply, response) = oneshot::channel();
        self.commands
            .send(NetworkCommand::Dial {
                target: target.to_string(),
                reply,
            })
            .map_err(|_| "TCP tunnel is closed")?;
        match tokio::time::timeout(Duration::from_secs(20), response).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err("TCP tunnel closed during connect".into()),
            Err(_) => Err("TCP connect timed out".into()),
        }
    }
}

struct Actor {
    link: Link,
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
    mtu: usize,
    listeners: Vec<Listener>,
    hooks: ProxyHooks,
    always_reconnect: bool,
    commands: mpsc::UnboundedSender<NetworkCommand>,
    receiver: mpsc::UnboundedReceiver<NetworkCommand>,
}

impl Actor {
    async fn run(mut self) {
        let mut first_connection = true;
        let mut pending = Vec::new();
        loop {
            if !first_connection && !self.always_reconnect && pending.is_empty() {
                loop {
                    match self.receiver.recv().await {
                        Some(command @ NetworkCommand::Dial { .. }) => {
                            pending.push(command);
                            break;
                        }
                        Some(_) => {}
                        None => return,
                    }
                }
            }
            let tunnel = self.link.dial().await;
            let tunnel = match tunnel {
                Ok(tunnel) => tunnel,
                Err(err) => {
                    log_warn!("TCP tunnel connect failed: {err}");
                    tokio::time::sleep(self.link.reconnect_delay).await;
                    continue;
                }
            };
            run_tunnel_hook(&self.hooks, "connect", self.link.endpoint);
            let (datagrams, mut capsules) = tunnel.split();
            tokio::spawn(async move { while let Ok(Some(_)) = capsules.next_capsule().await {} });
            log_info!("TCP tunnel connected");
            let (events, events_rx) = mpsc::unbounded_channel();
            let mut forwarder = Forwarder {
                datagrams: Arc::new(datagrams),
                listeners: self.listeners.clone(),
                local_v4: self.local_v4,
                local_v6: self.local_v6,
                mtu: self.mtu,
                connections: HashMap::new(),
                by_id: HashMap::new(),
                events,
                events_rx,
                commands: self.commands.clone(),
                next_id: 1,
                next_port: 49_152,
            };
            for command in pending.drain(..) {
                let outbound = forwarder.handle_command(command);
                if let Err(err) = forwarder.send_all(outbound) {
                    log_warn!("TCP tunnel send failed: {err}");
                    break;
                }
            }
            if let Err(err) = forwarder.run(&mut self.receiver).await {
                log_warn!("TCP tunnel lost: {err}");
            }
            if self.receiver.is_closed() {
                return;
            }
            run_tunnel_hook(&self.hooks, "disconnect", self.link.endpoint);
            first_connection = false;
            tokio::time::sleep(self.link.reconnect_delay).await;
        }
    }
}

fn run_tunnel_hook(hooks: &ProxyHooks, event: &str, endpoint: SocketAddr) {
    if hooks.scope != HookScope::Tunnel {
        return;
    }
    let path = if event == "connect" {
        &hooks.on_connect
    } else {
        &hooks.on_disconnect
    };
    let mut env = hooks.env.clone();
    env.push(("CARP_ENDPOINT".to_string(), endpoint.to_string()));
    hooks::run(path, event, &env);
}

#[derive(Clone)]
pub enum TunnelClient {
    L4(Arc<Proxy>),
    Ip(Arc<Network>),
    Hybrid(Arc<HybridClient>),
}

impl TunnelClient {
    pub fn l4(proxy: Arc<Proxy>) -> Arc<Self> {
        Arc::new(Self::L4(proxy))
    }

    pub fn ip(network: Arc<Network>) -> Arc<Self> {
        Arc::new(Self::Ip(network))
    }

    pub fn hybrid(l4: Proxy, ip: Arc<Network>, timeout: Duration) -> Arc<Self> {
        Arc::new(Self::Hybrid(Arc::new(HybridClient::new(l4, ip, timeout))))
    }

    pub async fn dial(&self, target: &str) -> Result<TunnelStream> {
        match self {
            Self::L4(proxy) => {
                let stream = proxy.dial(target).await?;
                Ok(TunnelStream::L4(stream.into_async_stream()))
            }
            Self::Ip(network) => Ok(TunnelStream::Duplex(network.dial(target).await?)),
            Self::Hybrid(hybrid) => hybrid.dial(target).await,
        }
    }
}

pub enum TunnelStream {
    Duplex(tokio::io::DuplexStream),
    L4(L4AsyncStream),
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Duplex(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            Self::L4(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Duplex(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            Self::L4(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Duplex(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            Self::L4(stream) => std::pin::Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Duplex(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            Self::L4(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
        }
    }
}

impl TunnelStream {
    pub async fn write_bytes(&mut self, bytes: Bytes) -> std::io::Result<()> {
        match self {
            Self::Duplex(stream) => stream.write_all(&bytes).await,
            Self::L4(stream) => stream.write_bytes(bytes).await,
        }
    }

    pub async fn relay(&mut self, tcp: &mut TcpStream) -> Result<()> {
        match self {
            Self::Duplex(stream) => crate::masque::relay_stream(tcp, stream).await,
            Self::L4(stream) => crate::masque::relay_l4_stream(tcp, stream).await,
        }
    }
}

pub struct HybridClient {
    l4: Proxy,
    ip: Arc<Network>,
    timeout: Duration,
    health: L4Health,
}

impl HybridClient {
    pub fn new(l4: Proxy, ip: Arc<Network>, timeout: Duration) -> Self {
        Self {
            l4,
            ip,
            timeout,
            health: L4Health::new(timeout),
        }
    }

    pub async fn dial(&self, target: &str) -> Result<TunnelStream> {
        if self.health.claim_probe() {
            match tokio::time::timeout(self.timeout, self.l4.dial(target)).await {
                Ok(Ok(stream)) => {
                    self.health.record_success();
                    return Ok(TunnelStream::L4(stream.into_async_stream()));
                }
                Ok(Err(err)) => {
                    self.health.record_failure();
                    log_warn!("L4 CONNECT to {target} failed: {err}; falling back to CONNECT-IP");
                }
                Err(_) => {
                    self.l4.invalidate().await;
                    self.health.record_failure();
                    log_warn!(
                        "L4 CONNECT to {target} timed out after {}ms; falling back to CONNECT-IP",
                        self.timeout.as_millis()
                    );
                }
            }
        }
        Ok(TunnelStream::Duplex(self.ip.dial(target).await?))
    }
}

struct L4Health {
    failures: AtomicU32,
    next_probe: Mutex<Option<Instant>>,
    timeout: Duration,
}

impl L4Health {
    fn new(timeout: Duration) -> Self {
        Self {
            failures: AtomicU32::new(0),
            next_probe: Mutex::new(None),
            timeout,
        }
    }

    fn claim_probe(&self) -> bool {
        let now = Instant::now();
        let mut next_probe = match self.next_probe.lock() {
            Ok(next_probe) => next_probe,
            Err(_) => return false,
        };
        if next_probe.is_some_and(|deadline| deadline > now) {
            return false;
        }
        *next_probe = Some(now + self.timeout + Duration::from_millis(100));
        true
    }

    fn record_success(&self) {
        self.failures.store(0, Ordering::Relaxed);
        if let Ok(mut next_probe) = self.next_probe.lock() {
            *next_probe = None;
        }
    }

    fn record_failure(&self) {
        let failures = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
        if let Ok(mut next_probe) = self.next_probe.lock() {
            *next_probe = Some(Instant::now() + l4_backoff(failures));
        }
    }
}

fn l4_backoff(failures: u32) -> Duration {
    match failures {
        0 | 1 => Duration::from_secs(5),
        2 => Duration::from_secs(15),
        _ => Duration::from_secs(60),
    }
}

pub async fn start_remote_forwarding(
    link: Link,
    ipv4: &str,
    ipv6: &str,
    mtu: usize,
    mappings: Vec<PortMapping>,
) -> Result<()> {
    Network::start(link, ipv4, ipv6, mtu, mappings, ProxyHooks::default(), true)?;
    std::future::pending::<()>().await;
    Ok(())
}

#[derive(Clone)]
struct Listener {
    addresses: Vec<IpAddr>,
    port: u16,
    target: String,
}

fn build_listeners(
    mappings: &[PortMapping],
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
) -> Result<Vec<Listener>> {
    let mut listeners = Vec::with_capacity(mappings.len());
    for mapping in mappings {
        let addresses = match mapping.bind.as_str() {
            "" | "localhost" => local_v4
                .map(IpAddr::V4)
                .into_iter()
                .chain(local_v6.map(IpAddr::V6))
                .collect::<Vec<_>>(),
            "0.0.0.0" => local_v4.map(IpAddr::V4).into_iter().collect(),
            "::" => local_v6.map(IpAddr::V6).into_iter().collect(),
            bind => {
                let address = bind
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<IpAddr>()
                    .map_err(|_| format!("invalid remote forwarding bind address: {bind}"))?;
                if !matches!(
                    (address, local_v4, local_v6),
                    (IpAddr::V4(ip), Some(v4), _) if ip == v4
                ) && !matches!(
                    (address, local_v4, local_v6),
                    (IpAddr::V6(ip), _, Some(v6)) if ip == v6
                ) {
                    return Err(format!(
                        "remote forwarding bind address {address} is not assigned to this tunnel"
                    )
                    .into());
                }
                vec![address]
            }
        };
        if addresses.is_empty() {
            return Err(format!(
                "remote forwarding bind address {} is not available in this tunnel",
                mapping.bind
            )
            .into());
        }
        listeners.push(Listener {
            addresses,
            port: mapping.local_port,
            target: join_authority(&mapping.remote_host, mapping.remote_port)?,
        });
    }
    Ok(listeners)
}

fn join_authority(host: &str, port: u16) -> Result<String> {
    if host.starts_with('[') {
        return Ok(format!("{host}:{port}"));
    }
    if host.contains(':') {
        return Ok(format!("[{host}]:{port}"));
    }
    if host.is_empty() {
        return Err("remote forwarding target host is empty".into());
    }
    Ok(format!("{host}:{port}"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct TcpKey {
    local: SocketAddr,
    remote: SocketAddr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConnectionState {
    SynSent,
    SynReceived,
    Established,
}

struct SentSegment {
    sequence_start: u32,
    packet: Bytes,
    sequence_end: u32,
    sequence_end_ext: u64,
    sent_at: Instant,
    retries: u8,
}

struct Connection {
    id: u64,
    target: String,
    state: ConnectionState,
    iss: u32,
    snd_una: u32,
    snd_una_ext: u64,
    snd_nxt: u32,
    snd_nxt_ext: u64,
    snd_window: u32,
    snd_wscale: u8,
    last_window: u16,
    cwnd: u32,
    ssthresh: u32,
    srtt: Option<Duration>,
    rttvar: Duration,
    rto: Duration,
    rto_backoff: u8,
    dup_acks: u8,
    fast_recovery: bool,
    sack_permitted: bool,
    sacked: Vec<(u32, u32)>,
    mss: usize,
    send_queue: VecDeque<Bytes>,
    queued_bytes: usize,
    unacked: BTreeMap<u64, SentSegment>,
    rcv_nxt: u32,
    pending_fin: Option<u32>,
    out_of_order: HashMap<u32, Bytes>,
    out_of_order_bytes: usize,
    remote_fin: bool,
    local_eof: bool,
    fin_sent: bool,
    pending_local_data: BytesMut,
    local_tx: Option<mpsc::UnboundedSender<LocalCommand>>,
    pending_dial: Option<oneshot::Sender<Result<tokio::io::DuplexStream>>>,
    last_activity: Instant,
    last_probe: Instant,
}

enum LocalCommand {
    Data(Bytes),
    Close,
}

enum LocalEvent {
    Data { id: u64, data: Bytes },
    Eof { id: u64 },
    Failed { id: u64, message: String },
}

enum StartLocal {
    Inbound(u64, String),
    Outbound(u64),
}

struct Forwarder {
    datagrams: Arc<DatagramTransport>,
    listeners: Vec<Listener>,
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
    mtu: usize,
    connections: HashMap<TcpKey, Connection>,
    by_id: HashMap<u64, TcpKey>,
    events: mpsc::UnboundedSender<LocalEvent>,
    events_rx: mpsc::UnboundedReceiver<LocalEvent>,
    commands: mpsc::UnboundedSender<NetworkCommand>,
    next_id: u64,
    next_port: u16,
}

impl Forwarder {
    async fn run(&mut self, commands: &mut mpsc::UnboundedReceiver<NetworkCommand>) -> Result<()> {
        let mut tick = tokio::time::interval(Duration::from_millis(200));
        loop {
            tokio::select! {
                packet = self.datagrams.recv_packet() => {
                    let packet = packet?;
                    let outbound = self.handle_packet(packet);
                    self.send_all(outbound)?;
                }
                event = self.events_rx.recv() => {
                    if let Some(event) = event {
                        let outbound = self.handle_local_event(event);
                        self.send_all(outbound)?;
                    }
                }
                command = commands.recv() => {
                    if let Some(command) = command {
                        let outbound = self.handle_command(command);
                        self.send_all(outbound)?;
                    } else {
                        return Err("TCP tunnel command channel closed".into());
                    }
                }
                _ = tick.tick() => {
                    let outbound = self.handle_tick();
                    self.send_all(outbound)?;
                }
            }
        }
    }

    fn handle_command(&mut self, command: NetworkCommand) -> Vec<Bytes> {
        match command {
            NetworkCommand::Dial { target, reply } => self.begin_dial(target, reply),
            NetworkCommand::Write { id, data } => {
                let Some(key) = self.by_id.get(&id).copied() else {
                    return Vec::new();
                };
                let Some(connection) = self.connections.get_mut(&key) else {
                    return Vec::new();
                };
                connection.last_activity = Instant::now();
                queue_send_data(connection, data);
                self.service_connection(key)
            }
            NetworkCommand::CloseWrite { id } => {
                let Some(key) = self.by_id.get(&id).copied() else {
                    return Vec::new();
                };
                let Some(connection) = self.connections.get_mut(&key) else {
                    return Vec::new();
                };
                connection.local_eof = true;
                self.service_connection(key)
            }
            NetworkCommand::Abort { id } => {
                let Some(key) = self.by_id.get(&id).copied() else {
                    return Vec::new();
                };
                let packet = self.reset_packet(key);
                self.remove_connection(key, true);
                packet.into_iter().collect()
            }
        }
    }

    fn begin_dial(
        &mut self,
        target: String,
        reply: oneshot::Sender<Result<tokio::io::DuplexStream>>,
    ) -> Vec<Bytes> {
        if reply.is_closed() {
            return Vec::new();
        }
        let remote = match target.parse::<SocketAddr>() {
            Ok(remote) => remote,
            Err(_) => {
                let _ = reply.send(Err(format!(
                    "TCP target must be a resolved address: {target}"
                )
                .into()));
                return Vec::new();
            }
        };
        let local_ip = match remote.ip() {
            IpAddr::V4(_) => self.local_v4.map(IpAddr::V4),
            IpAddr::V6(_) => self.local_v6.map(IpAddr::V6),
        };
        let Some(local_ip) = local_ip else {
            let _ = reply.send(Err("tunnel has no address for this target family".into()));
            return Vec::new();
        };
        let Some(local) = self.allocate_port(local_ip, remote) else {
            let _ = reply.send(Err("TCP tunnel has no free source ports".into()));
            return Vec::new();
        };
        let key = TcpKey { local, remote };
        let iss = random_u32();
        let mss = self.max_segment_size(key);
        let syn = build_tcp_segment(
            key,
            iss,
            0,
            SYN,
            &[],
            Some(mss.min(u16::MAX as usize) as u16),
        );
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let now = Instant::now();
        let mut connection = Connection {
            id,
            target,
            state: ConnectionState::SynSent,
            iss,
            snd_una: iss,
            snd_una_ext: u64::from(iss),
            snd_nxt: iss.wrapping_add(1),
            snd_nxt_ext: u64::from(iss) + 1,
            snd_window: ADVERTISED_WINDOW,
            snd_wscale: 0,
            last_window: 0,
            cwnd: initial_cwnd(mss),
            ssthresh: MAX_CWND,
            srtt: None,
            rttvar: INITIAL_RTO / 2,
            rto: INITIAL_RTO,
            rto_backoff: 0,
            dup_acks: 0,
            fast_recovery: false,
            sack_permitted: false,
            sacked: Vec::new(),
            mss,
            send_queue: VecDeque::new(),
            queued_bytes: 0,
            unacked: BTreeMap::new(),
            rcv_nxt: 0,
            pending_fin: None,
            out_of_order: HashMap::new(),
            out_of_order_bytes: 0,
            remote_fin: false,
            local_eof: false,
            fin_sent: false,
            pending_local_data: BytesMut::new(),
            local_tx: None,
            pending_dial: Some(reply),
            last_activity: now,
            last_probe: now,
        };
        connection.unacked.insert(
            u64::from(iss),
            SentSegment {
                sequence_start: iss,
                packet: syn.clone(),
                sequence_end: iss.wrapping_add(1),
                sequence_end_ext: u64::from(iss) + 1,
                sent_at: now,
                retries: 0,
            },
        );
        self.connections.insert(key, connection);
        self.by_id.insert(id, key);
        vec![syn]
    }

    fn allocate_port(&mut self, local_ip: IpAddr, remote: SocketAddr) -> Option<SocketAddr> {
        for _ in 0..16_384 {
            let port = self.next_port;
            self.next_port = if self.next_port == u16::MAX {
                49_152
            } else {
                self.next_port + 1
            };
            let local = SocketAddr::new(local_ip, port);
            let key = TcpKey { local, remote };
            if !self.connections.contains_key(&key) {
                return Some(local);
            }
        }
        None
    }

    fn send_all(&self, packets: Vec<Bytes>) -> Result<()> {
        for packet in packets {
            self.datagrams.send_packet(&packet)?;
        }
        Ok(())
    }

    fn handle_packet(&mut self, packet: Bytes) -> Vec<Bytes> {
        let Some(segment) = parse_tcp_packet_bytes(&packet) else {
            return Vec::new();
        };
        let key = TcpKey {
            local: segment.destination,
            remote: segment.source,
        };

        if segment.flags & RST != 0 {
            self.remove_connection(key, true);
            return Vec::new();
        }

        if segment.flags & SYN != 0 && segment.flags & ACK == 0 {
            if let Some(existing) = self.connections.get(&key) {
                if existing.state == ConnectionState::SynReceived
                    && existing.rcv_nxt == segment.sequence.wrapping_add(1)
                {
                    if let Some(front) = existing.unacked.values().next() {
                        return vec![front.packet.clone()];
                    }
                }
                let reset = self.reset_packet(key);
                self.remove_connection(key, true);
                return reset.into_iter().collect();
            }
            let Some(listener) = self.find_listener(segment.destination).cloned() else {
                return if self.is_local_address(segment.destination.ip()) {
                    build_rst_for(&key, &segment).into_iter().collect()
                } else {
                    Vec::new()
                };
            };
            return self.accept_syn(key, &listener, segment);
        }

        if !self.connections.contains_key(&key) {
            return if self.is_local_address(segment.destination.ip()) {
                build_rst_for(&key, &segment).into_iter().collect()
            } else {
                Vec::new()
            };
        }
        self.handle_segment(key, segment)
    }

    fn accept_syn(&mut self, key: TcpKey, listener: &Listener, segment: TcpSegment) -> Vec<Bytes> {
        let iss = random_u32();
        let max_mss = self.max_segment_size(key);
        let peer_mss = segment.mss.unwrap_or(536) as usize;
        let mss = max_mss.min(peer_mss).max(1);
        let synack = build_tcp_segment(
            key,
            iss,
            segment.sequence.wrapping_add(1),
            SYN | ACK,
            &[],
            Some(max_mss.min(u16::MAX as usize) as u16),
        );
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let now = Instant::now();
        let snd_wscale = segment.window_scale.unwrap_or(0);
        let mut connection = Connection {
            id,
            target: listener.target.clone(),
            state: ConnectionState::SynReceived,
            iss,
            snd_una: iss,
            snd_una_ext: u64::from(iss),
            snd_nxt: iss.wrapping_add(1),
            snd_nxt_ext: u64::from(iss) + 1,
            snd_window: u32::from(segment.window),
            snd_wscale,
            last_window: segment.window,
            cwnd: initial_cwnd(mss),
            ssthresh: MAX_CWND,
            srtt: None,
            rttvar: INITIAL_RTO / 2,
            rto: INITIAL_RTO,
            rto_backoff: 0,
            dup_acks: 0,
            fast_recovery: false,
            sack_permitted: segment.sack_permitted,
            sacked: Vec::new(),
            mss,
            send_queue: VecDeque::new(),
            queued_bytes: 0,
            unacked: BTreeMap::new(),
            rcv_nxt: segment.sequence.wrapping_add(1),
            pending_fin: None,
            out_of_order: HashMap::new(),
            out_of_order_bytes: 0,
            remote_fin: false,
            local_eof: false,
            fin_sent: false,
            pending_local_data: BytesMut::new(),
            local_tx: None,
            pending_dial: None,
            last_activity: now,
            last_probe: now,
        };
        connection.unacked.insert(
            u64::from(iss),
            SentSegment {
                sequence_start: iss,
                packet: synack.clone(),
                sequence_end: iss.wrapping_add(1),
                sequence_end_ext: u64::from(iss) + 1,
                sent_at: now,
                retries: 0,
            },
        );
        self.connections.insert(key, connection);
        self.by_id.insert(id, key);
        vec![synack]
    }

    fn handle_segment(&mut self, key: TcpKey, segment: TcpSegment) -> Vec<Bytes> {
        let mut outbound = Vec::new();
        let mut reset = false;
        let mut start_local = None;
        let mut handshake_ack = false;
        {
            let Some(connection) = self.connections.get_mut(&key) else {
                return Vec::new();
            };
            let now = Instant::now();
            connection.last_activity = now;

            if connection.state == ConnectionState::SynSent {
                if segment.flags & (SYN | ACK) != SYN | ACK
                    || segment.acknowledgement != connection.iss.wrapping_add(1)
                {
                    reset = true;
                } else {
                    if let Some(front) = connection.unacked.values().next() {
                        if front.retries == 0 {
                            note_rtt(connection, now.saturating_duration_since(front.sent_at));
                        }
                    }
                    connection.snd_una = segment.acknowledgement;
                    connection.snd_una_ext = u64::from(connection.iss) + 1;
                    connection.unacked.pop_first();
                    connection.snd_wscale = segment.window_scale.unwrap_or(0);
                    connection.snd_window = u32::from(segment.window);
                    connection.last_window = segment.window;
                    connection.sack_permitted = segment.sack_permitted;
                    connection.mss = connection
                        .mss
                        .min(segment.mss.unwrap_or(536) as usize)
                        .max(1);
                    connection.rcv_nxt = segment.sequence.wrapping_add(1);
                    connection.state = ConnectionState::Established;
                    start_local = Some(StartLocal::Outbound(connection.id));
                    handshake_ack = true;
                }
            } else if segment.flags & ACK != 0 {
                if seq_after(segment.acknowledgement, connection.snd_nxt) {
                    reset = true;
                } else {
                    let window_unchanged = segment.window == connection.last_window;
                    connection.last_window = segment.window;
                    if !seq_after(connection.snd_una, segment.acknowledgement) {
                        connection.snd_window =
                            scaled_window(segment.window, connection.snd_wscale);
                    }
                    merge_sack_blocks(connection, &segment.sack_blocks);
                    if seq_after(segment.acknowledgement, connection.snd_una) {
                        let acked = segment.acknowledgement.wrapping_sub(connection.snd_una);
                        if let Some(front) = connection.unacked.values().next() {
                            if front.retries == 0 {
                                note_rtt(connection, now.saturating_duration_since(front.sent_at));
                            }
                        }
                        connection.snd_una = segment.acknowledgement;
                        connection.snd_una_ext =
                            extend_sequence(connection.snd_una_ext, segment.acknowledgement);
                        if connection.fast_recovery {
                            connection.cwnd = connection.ssthresh.clamp(4 * 1024, MAX_CWND);
                            connection.fast_recovery = false;
                        } else {
                            note_ack(connection, acked);
                        }
                        connection.dup_acks = 0;
                        trim_sacked(connection);
                        while connection
                            .unacked
                            .first_key_value()
                            .is_some_and(|(_, segment)| {
                                segment.sequence_end_ext <= connection.snd_una_ext
                            })
                        {
                            connection.unacked.pop_first();
                        }
                        if connection.state == ConnectionState::SynReceived
                            && seq_at_or_after(connection.snd_una, connection.iss.wrapping_add(1))
                        {
                            connection.state = ConnectionState::Established;
                            start_local = Some(StartLocal::Inbound(
                                connection.id,
                                connection.target.clone(),
                            ));
                        }
                    } else if segment.acknowledgement == connection.snd_una
                        && segment.payload.is_empty()
                        && window_unchanged
                        && !connection.unacked.is_empty()
                    {
                        connection.dup_acks = connection.dup_acks.saturating_add(1);
                        if connection.dup_acks == DUPACK_THRESHOLD {
                            let flight = connection.snd_nxt.wrapping_sub(connection.snd_una);
                            let floor = (connection.mss as u32).saturating_mul(2);
                            connection.ssthresh = (flight / 2).max(floor).min(MAX_CWND);
                            connection.cwnd = connection
                                .ssthresh
                                .saturating_add((connection.mss as u32).saturating_mul(3))
                                .min(MAX_CWND);
                            connection.fast_recovery = true;
                            if let Some(packet) = retransmit_first_missing(connection, now) {
                                outbound.push(packet);
                            }
                        } else if connection.fast_recovery {
                            connection.cwnd = connection
                                .cwnd
                                .saturating_add(connection.mss as u32)
                                .min(MAX_CWND);
                        }
                    } else {
                        connection.dup_acks = 0;
                    }
                }
            }

            if !reset {
                let mut received = handshake_ack;
                let payload_len = segment.payload.len();
                if payload_len != 0 {
                    if segment.sequence == connection.rcv_nxt {
                        deliver_local(connection, segment.payload);
                        connection.rcv_nxt = connection.rcv_nxt.wrapping_add(payload_len as u32);
                        drain_out_of_order(connection);
                        received = true;
                    } else if seq_after(segment.sequence, connection.rcv_nxt) {
                        let duplicate = connection.out_of_order.contains_key(&segment.sequence);
                        if !duplicate
                            && connection.out_of_order.len() < MAX_OUT_OF_ORDER
                            && connection.out_of_order_bytes + payload_len <= MAX_OUT_OF_ORDER_BYTES
                        {
                            connection
                                .out_of_order
                                .insert(segment.sequence, segment.payload);
                            connection.out_of_order_bytes += payload_len;
                        }
                        received = true;
                    } else {
                        let offset = connection.rcv_nxt.wrapping_sub(segment.sequence) as usize;
                        if offset < payload_len {
                            deliver_local(connection, segment.payload.slice(offset..));
                            connection.rcv_nxt = connection
                                .rcv_nxt
                                .wrapping_add((payload_len - offset) as u32);
                            drain_out_of_order(connection);
                        }
                        received = true;
                    }
                }
                if segment.flags & FIN != 0 {
                    let fin = segment.sequence.wrapping_add(payload_len as u32);
                    if seq_at_or_after(fin, connection.rcv_nxt) {
                        connection.pending_fin = Some(match connection.pending_fin {
                            Some(current) if seq_after(current, fin) => fin,
                            Some(current) => current,
                            None => fin,
                        });
                    }
                    consume_fin(connection);
                    received = true;
                }

                if received {
                    let sacks = if connection.sack_permitted {
                        local_sack_blocks(&connection.out_of_order, connection.rcv_nxt)
                    } else {
                        Vec::new()
                    };
                    outbound.push(build_tcp_segment_with_sack(
                        key,
                        connection.snd_nxt,
                        connection.rcv_nxt,
                        ACK,
                        &[],
                        None,
                        &sacks,
                    ));
                }
            }
        }

        if reset {
            let packet = self.reset_packet(key);
            self.remove_connection(key, true);
            return packet.into_iter().collect();
        }
        match start_local {
            Some(StartLocal::Inbound(id, target)) => {
                self.start_local_connection(key, id, target);
            }
            Some(StartLocal::Outbound(id)) => {
                self.start_virtual_connection(key, id);
            }
            None => {}
        }
        outbound.extend(self.service_connection(key));
        outbound
    }

    fn start_local_connection(&mut self, key: TcpKey, id: u64, target: String) {
        let Some(connection) = self.connections.get_mut(&key) else {
            return;
        };
        if connection.local_tx.is_some() {
            return;
        }
        let (tx, rx) = mpsc::unbounded_channel();
        connection.local_tx = Some(tx);
        flush_pending_local(connection);
        let events = self.events.clone();
        tokio::spawn(async move {
            match TcpStream::connect(&target).await {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    local_connection_loop(stream, id, events, rx).await;
                }
                Err(err) => {
                    let _ = events.send(LocalEvent::Failed {
                        id,
                        message: err.to_string(),
                    });
                }
            }
        });
    }

    fn start_virtual_connection(&mut self, key: TcpKey, id: u64) {
        let Some(connection) = self.connections.get_mut(&key) else {
            return;
        };
        if connection.local_tx.is_some() {
            return;
        }
        let (commands, receiver) = mpsc::unbounded_channel();
        connection.local_tx = Some(commands);
        flush_pending_local(connection);
        let reply = connection.pending_dial.take();
        let (client, server) = tokio::io::duplex(64 * 1024);
        let network_commands = self.commands.clone();
        tokio::spawn(virtual_connection_loop(
            server,
            id,
            network_commands,
            receiver,
        ));
        if let Some(reply) = reply {
            let _ = reply.send(Ok(client));
        }
    }

    fn handle_local_event(&mut self, event: LocalEvent) -> Vec<Bytes> {
        let (id, kind) = match event {
            LocalEvent::Data { id, data } => (id, LocalEventKind::Data(data)),
            LocalEvent::Eof { id } => (id, LocalEventKind::Eof),
            LocalEvent::Failed { id, message } => (id, LocalEventKind::Failed(message)),
        };
        let Some(key) = self.by_id.get(&id).copied() else {
            return Vec::new();
        };
        let Some(connection) = self.connections.get_mut(&key) else {
            return Vec::new();
        };
        connection.last_activity = Instant::now();
        match kind {
            LocalEventKind::Data(data) => {
                queue_send_data(connection, data);
            }
            LocalEventKind::Eof => connection.local_eof = true,
            LocalEventKind::Failed(message) => {
                log_warn!("Remote forwarding local target {key:?} failed: {message}");
                let packet = build_tcp_segment(
                    key,
                    connection.snd_nxt,
                    connection.rcv_nxt,
                    RST | ACK,
                    &[],
                    None,
                );
                self.remove_connection(key, true);
                return vec![packet];
            }
        }
        self.service_connection(key)
    }

    fn service_connection(&mut self, key: TcpKey) -> Vec<Bytes> {
        let Some(connection) = self.connections.get_mut(&key) else {
            return Vec::new();
        };
        if connection.state != ConnectionState::Established {
            return Vec::new();
        }
        let mut outbound = Vec::new();
        loop {
            let outstanding = connection.snd_nxt.wrapping_sub(connection.snd_una);
            let window = connection.snd_window.min(connection.cwnd);
            if window == 0 || outstanding >= window {
                break;
            }
            if connection.send_queue.is_empty() {
                if connection.local_eof && !connection.fin_sent {
                    let sequence = connection.snd_nxt;
                    let packet =
                        build_tcp_segment(key, sequence, connection.rcv_nxt, FIN | ACK, &[], None);
                    let sequence_end_ext = connection.snd_nxt_ext + 1;
                    connection.snd_nxt = connection.snd_nxt.wrapping_add(1);
                    connection.snd_nxt_ext = sequence_end_ext;
                    connection.unacked.insert(
                        sequence_end_ext - 1,
                        SentSegment {
                            sequence_start: sequence,
                            packet: packet.clone(),
                            sequence_end: connection.snd_nxt,
                            sequence_end_ext,
                            sent_at: Instant::now(),
                            retries: 0,
                        },
                    );
                    connection.fin_sent = true;
                    outbound.push(packet);
                }
                break;
            }
            let allowance = (window - outstanding) as usize;
            let length = connection.queued_bytes.min(connection.mss).min(allowance);
            if length == 0 {
                break;
            }
            let payload = take_front_bytes(&mut connection.send_queue, length);
            connection.queued_bytes -= length;
            let sequence = connection.snd_nxt;
            let packet =
                build_tcp_segment(key, sequence, connection.rcv_nxt, PSH | ACK, &payload, None);
            let sequence_start_ext = connection.snd_nxt_ext;
            let sequence_end_ext = sequence_start_ext + length as u64;
            connection.snd_nxt = connection.snd_nxt.wrapping_add(length as u32);
            connection.snd_nxt_ext = sequence_end_ext;
            connection.unacked.insert(
                sequence_start_ext,
                SentSegment {
                    sequence_start: sequence,
                    packet: packet.clone(),
                    sequence_end: connection.snd_nxt,
                    sequence_end_ext,
                    sent_at: Instant::now(),
                    retries: 0,
                },
            );
            outbound.push(packet);
        }
        outbound
    }

    fn handle_tick(&mut self) -> Vec<Bytes> {
        let now = Instant::now();
        let keys = self.connections.keys().copied().collect::<Vec<_>>();
        let mut outbound = Vec::new();
        let mut reset = Vec::new();
        let mut graceful = Vec::new();
        for key in keys {
            let Some(connection) = self.connections.get_mut(&key) else {
                continue;
            };
            if now.duration_since(connection.last_activity) > MAX_IDLE {
                reset.push(key);
                continue;
            }
            let rto = current_rto(connection);
            if connection.snd_window == 0
                && (!connection.send_queue.is_empty()
                    || (connection.local_eof && !connection.fin_sent))
                && now.duration_since(connection.last_probe) >= rto
            {
                connection.last_probe = now;
                outbound.push(build_tcp_segment(
                    key,
                    connection.snd_nxt,
                    connection.rcv_nxt,
                    ACK,
                    &[],
                    None,
                ));
            }
            let timed_out = connection
                .unacked
                .values()
                .next()
                .is_some_and(|front| now.duration_since(front.sent_at) >= rto);
            if timed_out {
                note_timeout(connection);
                let floor = (connection.mss as u32).saturating_mul(2);
                connection.ssthresh = (connection.cwnd / 2).max(floor).min(MAX_CWND);
                connection.cwnd = (connection.mss as u32)
                    .saturating_mul(4)
                    .max(4 * 1024)
                    .min(connection.ssthresh);
            }
            if let Some(front) = connection.unacked.values_mut().next() {
                if now.duration_since(front.sent_at) >= rto {
                    if front.retries >= MAX_RETRIES {
                        reset.push(key);
                        continue;
                    }
                    front.retries += 1;
                    front.sent_at = now;
                    outbound.push(front.packet.clone());
                }
            }
            outbound.extend(self.service_connection(key));
            if let Some(connection) = self.connections.get(&key) {
                if connection.remote_fin
                    && connection.local_eof
                    && connection.fin_sent
                    && connection.unacked.is_empty()
                    && connection.send_queue.is_empty()
                {
                    graceful.push(key);
                }
            }
        }
        for key in reset {
            let reset = self.reset_packet(key);
            self.remove_connection(key, true);
            if let Some(packet) = reset {
                outbound.push(packet);
            }
        }
        for key in graceful {
            self.remove_connection(key, true);
        }
        outbound
    }

    fn find_listener(&self, destination: SocketAddr) -> Option<&Listener> {
        self.listeners.iter().find(|listener| {
            listener.port == destination.port() && listener.addresses.contains(&destination.ip())
        })
    }

    fn is_local_address(&self, address: IpAddr) -> bool {
        match address {
            IpAddr::V4(ip) => self.local_v4 == Some(ip),
            IpAddr::V6(ip) => self.local_v6 == Some(ip),
        }
    }

    fn max_segment_size(&self, key: TcpKey) -> usize {
        let overhead = if key.local.is_ipv4() { 40 } else { 60 };
        self.datagrams
            .max_packet_size()
            .min(self.mtu)
            .saturating_sub(overhead)
            .max(1)
    }

    fn reset_packet(&self, key: TcpKey) -> Option<Bytes> {
        let connection = self.connections.get(&key)?;
        Some(build_tcp_segment(
            key,
            connection.snd_nxt,
            connection.rcv_nxt,
            RST | ACK,
            &[],
            None,
        ))
    }

    fn remove_connection(&mut self, key: TcpKey, close_local: bool) -> Option<Connection> {
        let mut connection = self.connections.remove(&key)?;
        self.by_id.remove(&connection.id);
        if let Some(reply) = connection.pending_dial.take() {
            let _ = reply.send(Err("TCP connection closed before it was established".into()));
        }
        if close_local {
            if let Some(tx) = &connection.local_tx {
                let _ = tx.send(LocalCommand::Close);
            }
        }
        Some(connection)
    }
}

enum LocalEventKind {
    Data(Bytes),
    Eof,
    Failed(String),
}

fn deliver_local(connection: &mut Connection, data: Bytes) {
    if let Some(tx) = &connection.local_tx {
        let _ = tx.send(LocalCommand::Data(data));
    } else {
        connection.pending_local_data.extend_from_slice(&data);
    }
}

fn queue_send_data(connection: &mut Connection, data: Bytes) {
    if data.is_empty() {
        return;
    }
    connection.queued_bytes += data.len();
    connection.send_queue.push_back(data);
}

fn flush_pending_local(connection: &mut Connection) {
    let Some(tx) = &connection.local_tx else {
        return;
    };
    if !connection.pending_local_data.is_empty() {
        let data = std::mem::take(&mut connection.pending_local_data);
        let _ = tx.send(LocalCommand::Data(data.freeze()));
    }
    if connection.remote_fin {
        let _ = tx.send(LocalCommand::Close);
    }
}

fn consume_fin(connection: &mut Connection) {
    if !connection.remote_fin && connection.pending_fin == Some(connection.rcv_nxt) {
        connection.rcv_nxt = connection.rcv_nxt.wrapping_add(1);
        connection.remote_fin = true;
        if let Some(tx) = &connection.local_tx {
            let _ = tx.send(LocalCommand::Close);
        }
    }
}

fn drain_out_of_order(connection: &mut Connection) {
    while let Some(data) = connection.out_of_order.remove(&connection.rcv_nxt) {
        let length = data.len();
        connection.out_of_order_bytes = connection.out_of_order_bytes.saturating_sub(length);
        deliver_local(connection, data);
        connection.rcv_nxt = connection.rcv_nxt.wrapping_add(length as u32);
    }
    consume_fin(connection);
}

fn take_front_bytes(queue: &mut VecDeque<Bytes>, length: usize) -> Bytes {
    if length == 0 {
        return Bytes::new();
    }
    if queue.front().is_some_and(|front| front.len() >= length) {
        let front = queue.front_mut().expect("send queue front exists");
        let data = front.split_to(length);
        if front.is_empty() {
            queue.pop_front();
        }
        return data;
    }

    let mut data = BytesMut::with_capacity(length);
    let mut remaining = length;
    while remaining > 0 {
        let front = queue.front_mut().expect("send queue length mismatch");
        let take = front.len().min(remaining);
        data.extend_from_slice(&front[..take]);
        front.advance(take);
        remaining -= take;
        if front.is_empty() {
            queue.pop_front();
        }
    }
    data.freeze()
}

async fn local_connection_loop(
    stream: TcpStream,
    id: u64,
    events: mpsc::UnboundedSender<LocalEvent>,
    mut commands: mpsc::UnboundedReceiver<LocalCommand>,
) {
    let (mut read, mut write) = tokio::io::split(stream);
    let pool = tcp_local_read_pool();
    let mut read_open = true;
    let mut write_open = true;
    while read_open || write_open {
        tokio::select! {
            read_result = async {
                let mut buffer = pool.acquire();
                let read = read.read_buf(buffer.as_mut_buf()).await?;
                Ok::<_, std::io::Error>((buffer, read))
            }, if read_open => {
                match read_result {
                    Ok((_, 0)) => {
                        read_open = false;
                        let _ = events.send(LocalEvent::Eof { id });
                    }
                    Ok((buffer, _)) => {
                        let _ = events.send(LocalEvent::Data {
                            id,
                            data: buffer.into_bytes(),
                        });
                    }
                    Err(err) => {
                        let _ = events.send(LocalEvent::Failed {
                            id,
                            message: err.to_string(),
                        });
                        return;
                    }
                }
            }
            command = commands.recv(), if write_open => {
                match command {
                    Some(LocalCommand::Data(data)) => {
                        if let Err(err) = write.write_all(&data).await {
                            let _ = events.send(LocalEvent::Failed {
                                id,
                                message: err.to_string(),
                            });
                            return;
                        }
                    }
                    Some(LocalCommand::Close) => {
                        let _ = write.shutdown().await;
                        write_open = false;
                    }
                    None => return,
                }
            }
        }
    }
    let _ = write.shutdown().await;
}

async fn virtual_connection_loop(
    stream: tokio::io::DuplexStream,
    id: u64,
    commands: mpsc::UnboundedSender<NetworkCommand>,
    mut local_commands: mpsc::UnboundedReceiver<LocalCommand>,
) {
    let (mut read, mut write) = tokio::io::split(stream);
    let pool = tcp_local_read_pool();
    let mut read_open = true;
    let mut write_open = true;
    while read_open || write_open {
        tokio::select! {
            read_result = async {
                let mut buffer = pool.acquire();
                let read = read.read_buf(buffer.as_mut_buf()).await?;
                Ok::<_, std::io::Error>((buffer, read))
            }, if read_open => {
                match read_result {
                    Ok((_, 0)) => {
                        read_open = false;
                        let _ = commands.send(NetworkCommand::CloseWrite { id });
                    }
                    Ok((buffer, _)) => {
                        if commands
                            .send(NetworkCommand::Write {
                                id,
                                data: buffer.into_bytes(),
                            })
                            .is_err()
                        {
                            return;
                        }
                    }
                    Err(_) => {
                        let _ = commands.send(NetworkCommand::Abort { id });
                        return;
                    }
                }
            }
            command = local_commands.recv(), if write_open => {
                match command {
                    Some(LocalCommand::Data(data)) => {
                        if write.write_all(&data).await.is_err() {
                            let _ = commands.send(NetworkCommand::Abort { id });
                            return;
                        }
                    }
                    Some(LocalCommand::Close) => {
                        let _ = write.shutdown().await;
                        write_open = false;
                    }
                    None => {
                        let _ = commands.send(NetworkCommand::CloseWrite { id });
                        return;
                    }
                }
            }
        }
    }
    let _ = write.shutdown().await;
}

#[derive(Clone)]
struct TcpSegment {
    source: SocketAddr,
    destination: SocketAddr,
    sequence: u32,
    acknowledgement: u32,
    flags: u8,
    window: u16,
    payload: Bytes,
    mss: Option<u16>,
    window_scale: Option<u8>,
    sack_permitted: bool,
    sack_blocks: Vec<(u32, u32)>,
}

#[cfg(test)]
fn parse_tcp_packet(packet: &[u8]) -> Option<TcpSegment> {
    parse_tcp_packet_bytes(&Bytes::copy_from_slice(packet))
}

fn parse_tcp_packet_bytes(packet: &Bytes) -> Option<TcpSegment> {
    match packet.first()? >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            let fragment = u16::from_be_bytes([packet[6], packet[7]]);
            if header_len < 20
                || total_len < header_len
                || total_len > packet.len()
                || fragment & 0x3fff != 0
                || packet[9] != 6
            {
                return None;
            }
            let source = SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(
                    packet[12], packet[13], packet[14], packet[15],
                )),
                0,
            );
            let destination = SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(
                    packet[16], packet[17], packet[18], packet[19],
                )),
                0,
            );
            let tcp = packet.slice(header_len..total_len);
            if !valid_tcp_checksum(source.ip(), destination.ip(), &tcp) {
                return None;
            }
            parse_tcp_segment(source.ip(), destination.ip(), tcp)
        }
        6 => {
            if packet.len() < 40 || packet[6] != 6 {
                return None;
            }
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            let end = 40usize.checked_add(payload_len)?;
            if end > packet.len() || end < 60 {
                return None;
            }
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&packet[8..24]);
            let source = IpAddr::V6(Ipv6Addr::from(raw));
            raw.copy_from_slice(&packet[24..40]);
            let destination = IpAddr::V6(Ipv6Addr::from(raw));
            let tcp = packet.slice(40..end);
            if !valid_tcp_checksum(source, destination, &tcp) {
                return None;
            }
            parse_tcp_segment(source, destination, tcp)
        }
        _ => None,
    }
}

fn parse_tcp_segment(source: IpAddr, destination: IpAddr, tcp: Bytes) -> Option<TcpSegment> {
    if tcp.len() < 20 {
        return None;
    }
    let header_len = usize::from(tcp[12] >> 4) * 4;
    if header_len < 20 || header_len > tcp.len() {
        return None;
    }
    let flags = tcp[13];
    let options = parse_tcp_options(&tcp[20..header_len]);
    Some(TcpSegment {
        source: SocketAddr::new(source, u16::from_be_bytes([tcp[0], tcp[1]])),
        destination: SocketAddr::new(destination, u16::from_be_bytes([tcp[2], tcp[3]])),
        sequence: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        acknowledgement: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags,
        window: u16::from_be_bytes([tcp[14], tcp[15]]),
        payload: tcp.slice(header_len..),
        mss: options.mss,
        window_scale: options.window_scale,
        sack_permitted: options.sack_permitted,
        sack_blocks: options.sack_blocks,
    })
}

#[derive(Default)]
struct ParsedTcpOptions {
    mss: Option<u16>,
    window_scale: Option<u8>,
    sack_permitted: bool,
    sack_blocks: Vec<(u32, u32)>,
}

fn parse_tcp_options(options: &[u8]) -> ParsedTcpOptions {
    let mut parsed = ParsedTcpOptions::default();
    let mut offset = 0usize;
    while offset < options.len() {
        let kind = options[offset];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            offset += 1;
            continue;
        }
        let Some(length) = options.get(offset + 1).copied().map(usize::from) else {
            break;
        };
        if length < 2 || offset + length > options.len() {
            break;
        }
        if kind == 2 && length == 4 {
            parsed.mss = Some(u16::from_be_bytes([
                options[offset + 2],
                options[offset + 3],
            ]));
        } else if kind == 3 && length == 3 {
            if let Some(shift) = options.get(offset + 2) {
                parsed.window_scale = Some((*shift).min(14));
            }
        } else if kind == 4 && length == 2 {
            parsed.sack_permitted = true;
        } else if kind == 5 && length >= 10 && (length - 2).is_multiple_of(8) {
            for block in options[offset + 2..offset + length].as_chunks::<8>().0 {
                let start = u32::from_be_bytes([block[0], block[1], block[2], block[3]]);
                let end = u32::from_be_bytes([block[4], block[5], block[6], block[7]]);
                if seq_after(end, start) {
                    parsed.sack_blocks.push((start, end));
                }
            }
        }
        offset += length;
    }
    parsed
}

fn scaled_window(raw: u16, scale: u8) -> u32 {
    u32::from(raw) << u32::from(scale.min(14))
}

fn advertised_window() -> u16 {
    (ADVERTISED_WINDOW >> RCV_WSCALE).min(u16::MAX as u32) as u16
}

fn note_rtt(connection: &mut Connection, sample: Duration) {
    let sample = sample.clamp(Duration::from_millis(1), MAX_RTO);
    match connection.srtt {
        None => {
            connection.srtt = Some(sample);
            connection.rttvar = sample / 2;
        }
        Some(srtt) => {
            let delta = sample.abs_diff(srtt);
            connection.rttvar = (connection.rttvar * 3 + delta) / 4;
            connection.srtt = Some((srtt * 7 + sample) / 8);
        }
    }
    let srtt = connection.srtt.unwrap_or(INITIAL_RTO);
    connection.rto = (srtt + connection.rttvar * 4).clamp(MIN_RTO, MAX_RTO);
    connection.rto_backoff = 0;
}

fn current_rto(connection: &Connection) -> Duration {
    connection
        .rto
        .saturating_mul(1u32 << connection.rto_backoff.min(6))
        .min(MAX_BACKED_OFF_RTO)
}

fn note_timeout(connection: &mut Connection) {
    connection.rto_backoff = connection.rto_backoff.saturating_add(1).min(6);
    connection.dup_acks = 0;
    connection.fast_recovery = false;
}

fn initial_cwnd(mss: usize) -> u32 {
    (mss as u32)
        .saturating_mul(INITIAL_CWND_PACKETS)
        .clamp(4 * 1024, MAX_CWND)
}

fn note_ack(connection: &mut Connection, acked: u32) {
    if acked == 0 {
        return;
    }
    if connection.cwnd < connection.ssthresh {
        connection.cwnd = connection.cwnd.saturating_add(acked);
    } else {
        let mss = connection.mss as u32;
        let increment = mss.saturating_mul(mss) / connection.cwnd.max(1);
        connection.cwnd = connection.cwnd.saturating_add(increment.max(1));
    }
    connection.cwnd = connection.cwnd.min(MAX_CWND);
}

fn merge_sack_blocks(connection: &mut Connection, blocks: &[(u32, u32)]) {
    for &(start, end) in blocks {
        if !seq_after(end, start) || connection.sacked.contains(&(start, end)) {
            continue;
        }
        connection.sacked.push((start, end));
    }
    if connection.sacked.len() > MAX_SACK_BLOCKS {
        let excess = connection.sacked.len() - MAX_SACK_BLOCKS;
        connection.sacked.drain(..excess);
    }
}

fn trim_sacked(connection: &mut Connection) {
    let snd_una = connection.snd_una;
    connection.sacked.retain_mut(|(start, end)| {
        if seq_at_or_after(snd_una, *end) {
            return false;
        }
        if seq_after(snd_una, *start) {
            *start = snd_una;
        }
        true
    });
}

fn fully_sacked(connection: &Connection, start: u32, end: u32) -> bool {
    connection.sacked.iter().any(|&(sack_start, sack_end)| {
        seq_at_or_after(start, sack_start) && seq_at_or_after(sack_end, end)
    })
}

fn retransmit_first_missing(connection: &mut Connection, now: Instant) -> Option<Bytes> {
    let mut candidate = *connection.unacked.first_key_value()?.0;
    for (start, end) in sorted_sacked_ranges(connection) {
        if end <= candidate {
            continue;
        }
        if start > candidate {
            break;
        }
        candidate = end;
    }

    let key = {
        let mut segments = connection.unacked.range(candidate..);
        match segments.next() {
            Some((key, segment))
                if !fully_sacked(connection, segment.sequence_start, segment.sequence_end) =>
            {
                *key
            }
            Some(_) => segments
                .find(|(_, segment)| {
                    !fully_sacked(connection, segment.sequence_start, segment.sequence_end)
                })
                .map(|(key, _)| *key)?,
            None => {
                let (key, segment) = connection.unacked.range(..candidate).next_back()?;
                if fully_sacked(connection, segment.sequence_start, segment.sequence_end) {
                    return None;
                }
                *key
            }
        }
    };
    let segment = connection.unacked.get_mut(&key)?;
    if segment.retries >= MAX_RETRIES {
        return None;
    }
    segment.retries += 1;
    segment.sent_at = now;
    Some(segment.packet.clone())
}

fn sorted_sacked_ranges(connection: &Connection) -> Vec<(u64, u64)> {
    let mut ranges = connection
        .sacked
        .iter()
        .filter_map(|&(start, end)| {
            let start = extend_sequence(connection.snd_una_ext, start);
            let end = extend_sequence(connection.snd_una_ext, end);
            (end > start).then_some((start, end))
        })
        .collect::<Vec<_>>();
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some((_, last_end)) = merged.last_mut() {
            if start <= *last_end {
                *last_end = (*last_end).max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    merged
}

fn local_sack_blocks(out_of_order: &HashMap<u32, Bytes>, rcv_nxt: u32) -> Vec<(u32, u32)> {
    let mut ranges = out_of_order
        .iter()
        .filter(|(_, data)| !data.is_empty())
        .map(|(start, data)| (*start, start.wrapping_add(data.len() as u32)))
        .collect::<Vec<_>>();
    ranges.sort_by_key(|(start, _)| start.wrapping_sub(rcv_nxt));
    let mut merged: Vec<(u32, u32)> = Vec::new();
    for (start, end) in ranges {
        let start_offset = start.wrapping_sub(rcv_nxt);
        if start_offset >= (1u32 << 31) {
            continue;
        }
        if let Some((_, last_end)) = merged.last_mut() {
            let last_end_offset = last_end.wrapping_sub(rcv_nxt);
            if start_offset <= last_end_offset {
                if end.wrapping_sub(rcv_nxt) > last_end_offset {
                    *last_end = end;
                }
                continue;
            }
        }
        merged.push((start, end));
    }
    merged.truncate(3);
    merged
}

fn build_rst_for(key: &TcpKey, segment: &TcpSegment) -> Option<Bytes> {
    if segment.flags & RST != 0 {
        return None;
    }
    let mut acknowledgement = segment.sequence.wrapping_add(segment.payload.len() as u32);
    if segment.flags & SYN != 0 {
        acknowledgement = acknowledgement.wrapping_add(1);
    }
    if segment.flags & FIN != 0 {
        acknowledgement = acknowledgement.wrapping_add(1);
    }
    Some(build_tcp_segment(
        *key,
        segment.acknowledgement,
        acknowledgement,
        RST | ACK,
        &[],
        None,
    ))
}

fn build_tcp_segment(
    key: TcpKey,
    sequence: u32,
    acknowledgement: u32,
    flags: u8,
    payload: &[u8],
    mss: Option<u16>,
) -> Bytes {
    build_tcp_segment_with_sack(key, sequence, acknowledgement, flags, payload, mss, &[])
}

fn build_tcp_segment_with_sack(
    key: TcpKey,
    sequence: u32,
    acknowledgement: u32,
    flags: u8,
    payload: &[u8],
    mss: Option<u16>,
    sack_blocks: &[(u32, u32)],
) -> Bytes {
    build_tcp_segment_with_pool(
        tcp_packet_pool(),
        key,
        sequence,
        acknowledgement,
        flags,
        payload,
        mss,
        sack_blocks,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_tcp_segment_with_pool(
    pool: &Arc<BufferPool>,
    key: TcpKey,
    sequence: u32,
    acknowledgement: u32,
    flags: u8,
    payload: &[u8],
    mss: Option<u16>,
    sack_blocks: &[(u32, u32)],
) -> Bytes {
    let mut options = [0u8; 40];
    let options_len = if flags & SYN != 0 {
        let mss = mss.unwrap_or(536);
        options[..12].copy_from_slice(&[
            2,
            4,
            (mss >> 8) as u8,
            mss as u8,
            1,
            3,
            3,
            RCV_WSCALE,
            4,
            2,
            1,
            1,
        ]);
        12
    } else if sack_blocks.is_empty() {
        0
    } else {
        let block_count = sack_blocks.len().min(3);
        options[..4].copy_from_slice(&[1, 1, 5, (2 + block_count * 8) as u8]);
        let mut offset = 4;
        for (start, end) in sack_blocks.iter().take(block_count) {
            options[offset..offset + 4].copy_from_slice(&start.to_be_bytes());
            options[offset + 4..offset + 8].copy_from_slice(&end.to_be_bytes());
            offset += 8;
        }
        while !offset.is_multiple_of(4) {
            options[offset] = 1;
            offset += 1;
        }
        offset
    };
    let tcp_header_len = 20 + options_len;
    let tcp_len = tcp_header_len + payload.len();
    let Some((pseudo, pseudo_len)) = pseudo_header(key.local.ip(), key.remote.ip(), tcp_len) else {
        return Bytes::new();
    };
    let ip_header_len = match (key.local.ip(), key.remote.ip()) {
        (IpAddr::V4(_), IpAddr::V4(_)) => 20,
        (IpAddr::V6(_), IpAddr::V6(_)) => 40,
        _ => return Bytes::new(),
    };
    let total_len = ip_header_len + tcp_len;
    if total_len > u16::MAX as usize {
        return Bytes::new();
    }
    let mut packet = pool.acquire();
    packet.resize(total_len);
    {
        let data = packet.as_mut_slice();
        let tcp = &mut data[ip_header_len..];
        tcp[0..2].copy_from_slice(&key.local.port().to_be_bytes());
        tcp[2..4].copy_from_slice(&key.remote.port().to_be_bytes());
        tcp[4..8].copy_from_slice(&sequence.to_be_bytes());
        tcp[8..12].copy_from_slice(&acknowledgement.to_be_bytes());
        tcp[12] = ((tcp_header_len / 4) as u8) << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&advertised_window().to_be_bytes());
        tcp[20..tcp_header_len].copy_from_slice(&options[..options_len]);
        tcp[tcp_header_len..].copy_from_slice(payload);
    }
    let tcp_checksum = checksum_parts(&[
        &pseudo[..pseudo_len],
        &packet.as_mut_slice()[ip_header_len..],
    ]);
    packet.as_mut_slice()[ip_header_len + 16..ip_header_len + 18]
        .copy_from_slice(&tcp_checksum.to_be_bytes());

    match (key.local.ip(), key.remote.ip()) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let data = packet.as_mut_slice();
            data[0] = 0x45;
            data[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            let id = IP_ID.fetch_add(1, Ordering::Relaxed);
            data[4..6].copy_from_slice(&id.to_be_bytes());
            data[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
            data[8] = 64;
            data[9] = 6;
            data[12..16].copy_from_slice(&source.octets());
            data[16..20].copy_from_slice(&destination.octets());
            let header_checksum = checksum(&data[..20]);
            data[10..12].copy_from_slice(&header_checksum.to_be_bytes());
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            let data = packet.as_mut_slice();
            data[0] = 0x60;
            data[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
            data[6] = 6;
            data[7] = 64;
            data[8..24].copy_from_slice(&source.octets());
            data[24..40].copy_from_slice(&destination.octets());
        }
        _ => return Bytes::new(),
    }
    packet.into_bytes()
}

fn valid_tcp_checksum(source: IpAddr, destination: IpAddr, tcp: &[u8]) -> bool {
    let Some((pseudo, pseudo_len)) = pseudo_header(source, destination, tcp.len()) else {
        return false;
    };
    checksum_parts(&[&pseudo[..pseudo_len], tcp]) == 0
}

fn pseudo_header(source: IpAddr, destination: IpAddr, tcp_len: usize) -> Option<([u8; 40], usize)> {
    let mut pseudo = [0u8; 40];
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            pseudo[..4].copy_from_slice(&source.octets());
            pseudo[4..8].copy_from_slice(&destination.octets());
            pseudo[9] = 6;
            pseudo[10..12].copy_from_slice(&(tcp_len as u16).to_be_bytes());
            Some((pseudo, 12))
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            pseudo[..16].copy_from_slice(&source.octets());
            pseudo[16..32].copy_from_slice(&destination.octets());
            pseudo[32..36].copy_from_slice(&(tcp_len as u32).to_be_bytes());
            pseudo[39] = 6;
            Some((pseudo, 40))
        }
        _ => None,
    }
}

fn random_u32() -> u32 {
    let mut bytes = [0u8; 4];
    if getrandom::fill(&mut bytes).is_err() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos() as u32)
            .unwrap_or(1);
        return nanos.max(1);
    }
    u32::from_be_bytes(bytes)
}

fn seq_after(left: u32, right: u32) -> bool {
    left != right && left.wrapping_sub(right) < (1u32 << 31)
}

fn seq_at_or_after(left: u32, right: u32) -> bool {
    left == right || seq_after(left, right)
}

fn extend_sequence(base: u64, sequence: u32) -> u64 {
    let delta = (sequence.wrapping_sub(base as u32) as i32) as i64;
    (base as i64 + delta) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::masque::TestTransport;

    fn test_forwarder(
        transport: Arc<TestTransport>,
        listeners: Vec<Listener>,
    ) -> (
        Forwarder,
        mpsc::UnboundedReceiver<NetworkCommand>,
        mpsc::UnboundedSender<NetworkCommand>,
    ) {
        let (commands, receiver) = mpsc::unbounded_channel();
        let (events, events_rx) = mpsc::unbounded_channel();
        (
            Forwarder {
                datagrams: Arc::new(DatagramTransport::Test(transport)),
                listeners,
                local_v4: Some("100.96.0.3".parse().unwrap()),
                local_v6: Some("2606:4700::3".parse().unwrap()),
                mtu: 1280,
                connections: HashMap::new(),
                by_id: HashMap::new(),
                events,
                events_rx,
                commands: commands.clone(),
                next_id: 1,
                next_port: 49_152,
            },
            receiver,
            commands,
        )
    }

    fn from_peer(
        key: TcpKey,
        sequence: u32,
        acknowledgement: u32,
        flags: u8,
        payload: &[u8],
    ) -> Bytes {
        build_tcp_segment(
            TcpKey {
                local: key.remote,
                remote: key.local,
            },
            sequence,
            acknowledgement,
            flags,
            payload,
            (flags & SYN != 0).then_some(1200),
        )
    }

    fn from_peer_with_sack(key: TcpKey, acknowledgement: u32, sack_blocks: &[(u32, u32)]) -> Bytes {
        build_tcp_segment_with_sack(
            TcpKey {
                local: key.remote,
                remote: key.local,
            },
            1001,
            acknowledgement,
            ACK,
            &[],
            None,
            sack_blocks,
        )
    }

    fn connected_forwarder() -> (Forwarder, TcpKey) {
        let transport = TestTransport::new(1200);
        let (mut forwarder, _commands, _commands_tx) = test_forwarder(transport, Vec::new());
        let (reply, _response) = oneshot::channel();
        let packets = forwarder.handle_command(NetworkCommand::Dial {
            target: "100.96.0.2:443".to_string(),
            reply,
        });
        let syn = parse_tcp_packet(&packets[0]).unwrap();
        let key = TcpKey {
            local: syn.source,
            remote: syn.destination,
        };
        let synack = from_peer(key, 1000, syn.sequence.wrapping_add(1), SYN | ACK, &[]);
        forwarder.handle_packet(synack);
        (forwarder, key)
    }

    fn queue_segments(
        forwarder: &mut Forwarder,
        key: TcpKey,
        values: &[(u8, usize)],
    ) -> Vec<Bytes> {
        let connection = forwarder.connections.get_mut(&key).unwrap();
        connection.mss = 100;
        connection.snd_window = 1024 * 1024;
        connection.cwnd = 1024 * 1024;
        for (value, length) in values {
            queue_send_data(connection, Bytes::from(vec![*value; *length]));
        }
        forwarder
            .service_connection(key)
            .iter()
            .map(|packet| parse_tcp_packet(packet).unwrap().payload)
            .collect()
    }

    #[test]
    fn builds_and_parses_ipv4_tcp_packets() {
        let key = TcpKey {
            local: "100.96.0.3:8080".parse().unwrap(),
            remote: "100.96.0.2:40000".parse().unwrap(),
        };
        let packet = build_tcp_segment(key, 100, 200, SYN | ACK, &[], Some(1200));
        let segment = parse_tcp_packet(&packet).unwrap();
        assert_eq!(segment.source, key.local);
        assert_eq!(segment.destination, key.remote);
        assert_eq!(segment.sequence, 100);
        assert_eq!(segment.acknowledgement, 200);
        assert_eq!(segment.flags, SYN | ACK);
        assert_eq!(segment.mss, Some(1200));
        assert_eq!(segment.window_scale, Some(RCV_WSCALE));
        assert!(segment.sack_permitted);
    }

    #[test]
    fn packet_buffers_return_to_the_pool_after_transmission() {
        let pool = BufferPool::new(4, 128);
        let key = TcpKey {
            local: "100.96.0.3:8080".parse().unwrap(),
            remote: "100.96.0.2:40000".parse().unwrap(),
        };
        let packet =
            build_tcp_segment_with_pool(&pool, key, 100, 200, PSH | ACK, b"pooled", None, &[]);
        assert_eq!(pool.available(), 0);
        drop(packet);
        assert_eq!(pool.available(), 1);
        let reused =
            build_tcp_segment_with_pool(&pool, key, 101, 201, PSH | ACK, b"again", None, &[]);
        assert_eq!(pool.available(), 0);
        assert_eq!(parse_tcp_packet(&reused).unwrap().payload, &b"again"[..]);
    }

    #[test]
    fn builds_and_parses_ipv6_tcp_packets() {
        let key = TcpKey {
            local: "[2606:4700::3]:443".parse().unwrap(),
            remote: "[2606:4700::2]:40001".parse().unwrap(),
        };
        let packet = build_tcp_segment(key, 7, 9, PSH | ACK, b"hello", None);
        let segment = parse_tcp_packet(&packet).unwrap();
        assert_eq!(segment.payload, &b"hello"[..]);
        assert_eq!(segment.flags, PSH | ACK);
    }

    #[test]
    fn parsed_payload_keeps_the_packet_slice() {
        let key = TcpKey {
            local: "100.96.0.3:8080".parse().unwrap(),
            remote: "100.96.0.2:40000".parse().unwrap(),
        };
        let packet = build_tcp_segment(key, 1, 2, PSH | ACK, b"slice", None);
        let expected = packet[packet.len() - b"slice".len()..].as_ptr();
        let segment = parse_tcp_packet_bytes(&packet).unwrap();
        assert_eq!(&segment.payload[..], b"slice");
        assert_eq!(segment.payload.as_ptr(), expected);
    }

    #[tokio::test]
    async fn send_queue_tracks_queued_bytes() {
        let (mut forwarder, key) = connected_forwarder();
        let connection = forwarder.connections.get_mut(&key).unwrap();
        connection.mss = 4;
        connection.snd_window = 1024;
        connection.cwnd = 1024;
        queue_send_data(connection, Bytes::from_static(b"abcdef"));
        assert_eq!(connection.queued_bytes, 6);

        let packets = forwarder.service_connection(key);
        assert_eq!(packets.len(), 2);
        let payloads = packets
            .iter()
            .map(|packet| parse_tcp_packet(packet).unwrap().payload)
            .collect::<Vec<_>>();
        assert_eq!(payloads.iter().map(Bytes::len).sum::<usize>(), 6);
        assert_eq!(forwarder.connections.get(&key).unwrap().queued_bytes, 0);
    }

    #[tokio::test]
    async fn out_of_order_index_tracks_duplicates_and_bytes() {
        let (mut forwarder, key) = connected_forwarder();
        let acknowledgement = {
            let connection = forwarder.connections.get_mut(&key).unwrap();
            connection.rcv_nxt = 1001;
            connection.snd_una
        };

        let later = from_peer(key, 1004, acknowledgement, PSH | ACK, b"xyz");
        forwarder.handle_packet(later.clone());
        {
            let connection = forwarder.connections.get(&key).unwrap();
            assert_eq!(connection.out_of_order.len(), 1);
            assert_eq!(connection.out_of_order_bytes, 3);
            assert!(connection.out_of_order.contains_key(&1004));
        }

        forwarder.handle_packet(later);
        assert_eq!(
            forwarder.connections.get(&key).unwrap().out_of_order_bytes,
            3
        );

        let first = from_peer(key, 1001, acknowledgement, PSH | ACK, b"abc");
        forwarder.handle_packet(first);
        let connection = forwarder.connections.get(&key).unwrap();
        assert!(connection.out_of_order.is_empty());
        assert_eq!(connection.out_of_order_bytes, 0);
        assert_eq!(connection.rcv_nxt, 1007);
    }

    #[test]
    fn detects_corrupt_tcp_packets() {
        let key = TcpKey {
            local: "100.96.0.3:8080".parse().unwrap(),
            remote: "100.96.0.2:40000".parse().unwrap(),
        };
        let mut packet = build_tcp_segment(key, 1, 2, ACK, b"payload", None).to_vec();
        let last = packet.len() - 1;
        packet[last] ^= 0x80;
        assert!(parse_tcp_packet(&packet).is_none());
    }

    #[test]
    fn sequence_comparisons_handle_wraparound() {
        assert!(seq_after(1, u32::MAX));
        assert!(!seq_after(u32::MAX, 1));
        assert!(seq_at_or_after(5, 5));
    }

    #[test]
    fn extended_sequences_order_segments_across_wraparound() {
        let base = u64::from(u32::MAX);
        let first = extend_sequence(base, u32::MAX);
        let second = extend_sequence(base, 1);
        assert_eq!(first, base);
        assert_eq!(second, base + 2);
        assert!(second > first);
    }

    #[test]
    fn parses_sack_blocks_from_ack() {
        let key = TcpKey {
            local: "100.96.0.3:8080".parse().unwrap(),
            remote: "100.96.0.2:40000".parse().unwrap(),
        };
        let packet = build_tcp_segment_with_sack(key, 1, 2, ACK, &[], None, &[(10, 20), (20, 30)]);
        let segment = parse_tcp_packet(&packet).unwrap();
        assert_eq!(segment.sack_blocks, vec![(10, 20), (20, 30)]);
    }

    #[test]
    fn merges_adjacent_receive_sack_blocks() {
        let out_of_order = HashMap::from([
            (1006, Bytes::from(vec![0; 5])),
            (1001, Bytes::from(vec![0; 5])),
        ]);
        let ranges = local_sack_blocks(&out_of_order, 1001);
        assert_eq!(ranges, vec![(1001, 1011)]);
    }

    #[tokio::test]
    async fn rtt_estimator_updates_rto_and_timeout_backoff() {
        let (mut forwarder, key) = connected_forwarder();
        let connection = forwarder.connections.get_mut(&key).unwrap();
        assert!(current_rto(connection) >= MIN_RTO);

        connection.srtt = None;
        connection.rttvar = INITIAL_RTO / 2;
        connection.rto = INITIAL_RTO;
        note_rtt(connection, Duration::from_millis(100));
        assert_eq!(connection.srtt, Some(Duration::from_millis(100)));
        assert!(connection.rto >= Duration::from_millis(250));
        let sampled_rto = connection.rto;

        note_timeout(connection);
        assert_eq!(current_rto(connection), sampled_rto * 2);
        note_timeout(connection);
        assert_eq!(current_rto(connection), sampled_rto * 4);
    }

    #[tokio::test]
    async fn three_duplicate_acks_fast_retransmit_first_segment() {
        let (mut forwarder, key) = connected_forwarder();
        let payloads = queue_segments(&mut forwarder, key, &[(1, 100), (2, 100), (3, 100)]);
        assert_eq!(payloads.len(), 3);
        let acknowledgement = forwarder.connections.get(&key).unwrap().snd_una;

        assert!(forwarder
            .handle_packet(from_peer_with_sack(key, acknowledgement, &[]))
            .is_empty());
        assert!(forwarder
            .handle_packet(from_peer_with_sack(key, acknowledgement, &[]))
            .is_empty());
        let packets = forwarder.handle_packet(from_peer_with_sack(key, acknowledgement, &[]));
        assert_eq!(packets.len(), 1);
        assert_eq!(parse_tcp_packet(&packets[0]).unwrap().payload, payloads[0]);
        assert!(forwarder.connections.get(&key).unwrap().fast_recovery);
    }

    #[tokio::test]
    async fn sack_guided_fast_retransmit_skips_received_segment() {
        let (mut forwarder, key) = connected_forwarder();
        let payloads = queue_segments(&mut forwarder, key, &[(1, 100), (2, 100), (3, 100)]);
        assert_eq!(payloads.len(), 3);
        let connection = forwarder.connections.get(&key).unwrap();
        let acknowledgement = connection.snd_una;
        let first_end = connection.unacked.first_key_value().unwrap().1.sequence_end;

        for _ in 0..2 {
            assert!(forwarder
                .handle_packet(from_peer_with_sack(
                    key,
                    acknowledgement,
                    &[(acknowledgement, first_end)],
                ))
                .is_empty());
        }
        let packets = forwarder.handle_packet(from_peer_with_sack(
            key,
            acknowledgement,
            &[(acknowledgement, first_end)],
        ));
        assert_eq!(packets.len(), 1);
        assert_eq!(parse_tcp_packet(&packets[0]).unwrap().payload, payloads[1]);
    }

    #[tokio::test]
    async fn retransmission_timeout_backs_off_congestion_window() {
        let (mut forwarder, key) = connected_forwarder();
        queue_segments(&mut forwarder, key, &[(1, 100), (2, 100)]);
        let (cwnd_before, rto) = {
            let connection = forwarder.connections.get_mut(&key).unwrap();
            let rto = current_rto(connection);
            connection.unacked.values_mut().next().unwrap().sent_at =
                Instant::now() - rto - Duration::from_millis(1);
            (connection.cwnd, rto)
        };
        let packets = forwarder.handle_tick();
        assert_eq!(packets.len(), 1);
        let connection = forwarder.connections.get(&key).unwrap();
        assert!(connection.cwnd < cwnd_before);
        assert_eq!(connection.rto_backoff, 1);
        assert_eq!(current_rto(connection), rto * 2);
    }

    #[tokio::test]
    async fn outbound_handshake_carries_data_in_both_directions() {
        let transport = TestTransport::new(1200);
        let (mut forwarder, mut commands, _commands_tx) = test_forwarder(transport, Vec::new());
        let (reply, response) = oneshot::channel();
        let packets = forwarder.handle_command(NetworkCommand::Dial {
            target: "100.96.0.2:80".to_string(),
            reply,
        });
        assert_eq!(packets.len(), 1);
        let syn = parse_tcp_packet(&packets[0]).unwrap();
        assert_eq!(syn.flags, SYN);
        let key = TcpKey {
            local: syn.source,
            remote: syn.destination,
        };

        let synack = from_peer(key, 1000, syn.sequence.wrapping_add(1), SYN | ACK, &[]);
        let packets = forwarder.handle_packet(synack);
        assert_eq!(packets.len(), 1);
        let ack = parse_tcp_packet(&packets[0]).unwrap();
        assert_eq!(ack.flags, ACK);
        assert_eq!(ack.acknowledgement, 1001);
        assert_eq!(
            forwarder.connections.get(&key).unwrap().snd_window,
            u32::from(advertised_window())
        );

        let mut stream = response.await.unwrap().unwrap();
        stream.write_all(b"hello").await.unwrap();
        let command = tokio::time::timeout(Duration::from_secs(1), commands.recv())
            .await
            .unwrap()
            .unwrap();
        let packets = forwarder.handle_command(command);
        assert_eq!(packets.len(), 1);
        let outgoing = parse_tcp_packet(&packets[0]).unwrap();
        assert_eq!(outgoing.payload, &b"hello"[..]);

        let data_ack = from_peer(
            key,
            1001,
            outgoing
                .sequence
                .wrapping_add(outgoing.payload.len() as u32),
            ACK,
            &[],
        );
        forwarder.handle_packet(data_ack);
        let incoming = from_peer(
            key,
            1001,
            outgoing
                .sequence
                .wrapping_add(outgoing.payload.len() as u32),
            PSH | ACK,
            b"world",
        );
        let packets = forwarder.handle_packet(incoming);
        assert_eq!(parse_tcp_packet(&packets[0]).unwrap().acknowledgement, 1006);
        let mut received = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(1), stream.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&received, b"world");

        let fin = from_peer(
            key,
            1006,
            outgoing
                .sequence
                .wrapping_add(outgoing.payload.len() as u32),
            FIN | ACK,
            &[],
        );
        let packets = forwarder.handle_packet(fin);
        assert_eq!(parse_tcp_packet(&packets[0]).unwrap().acknowledgement, 1007);
        let mut eof = [0u8; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), stream.read(&mut eof))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }

    #[test]
    fn unacknowledged_syn_is_retransmitted() {
        let transport = TestTransport::new(1200);
        let (mut forwarder, _commands, _commands_tx) = test_forwarder(transport, Vec::new());
        let (reply, _response) = oneshot::channel();
        let packets = forwarder.handle_command(NetworkCommand::Dial {
            target: "100.96.0.2:443".to_string(),
            reply,
        });
        let syn = parse_tcp_packet(&packets[0]).unwrap();
        let connection = forwarder
            .connections
            .get_mut(&TcpKey {
                local: syn.source,
                remote: syn.destination,
            })
            .unwrap();
        connection.unacked.values_mut().next().unwrap().sent_at = Instant::now() - INITIAL_RTO;
        let packets = forwarder.handle_tick();
        assert_eq!(packets.len(), 1);
        let retransmitted = parse_tcp_packet(&packets[0]).unwrap();
        assert_eq!(retransmitted.sequence, syn.sequence);
        assert_eq!(retransmitted.flags, SYN);
    }

    #[tokio::test]
    async fn duplicate_segments_are_acknowledged() {
        let transport = TestTransport::new(1200);
        let (mut forwarder, _commands, _commands_tx) = test_forwarder(transport, Vec::new());
        let (reply, _response) = oneshot::channel();
        let packets = forwarder.handle_command(NetworkCommand::Dial {
            target: "100.96.0.2:80".to_string(),
            reply,
        });
        let syn = parse_tcp_packet(&packets[0]).unwrap();
        let key = TcpKey {
            local: syn.source,
            remote: syn.destination,
        };
        let synack = from_peer(key, 1000, syn.sequence.wrapping_add(1), SYN | ACK, &[]);
        forwarder.handle_packet(synack);

        let data = from_peer(key, 1001, syn.sequence.wrapping_add(1), PSH | ACK, b"abc");
        let packets = forwarder.handle_packet(data.clone());
        assert_eq!(parse_tcp_packet(&packets[0]).unwrap().acknowledgement, 1004);
        let packets = forwarder.handle_packet(data);
        assert_eq!(parse_tcp_packet(&packets[0]).unwrap().acknowledgement, 1004);
    }

    #[tokio::test]
    async fn duplicate_ack_window_update_resumes_transmission() {
        let transport = TestTransport::new(1200);
        let (mut forwarder, _commands, _commands_tx) = test_forwarder(transport, Vec::new());
        let (reply, _response) = oneshot::channel();
        let packets = forwarder.handle_command(NetworkCommand::Dial {
            target: "100.96.0.2:80".to_string(),
            reply,
        });
        let syn = parse_tcp_packet(&packets[0]).unwrap();
        let key = TcpKey {
            local: syn.source,
            remote: syn.destination,
        };
        let synack = from_peer(key, 1000, syn.sequence.wrapping_add(1), SYN | ACK, &[]);
        forwarder.handle_packet(synack);

        let acknowledgement = {
            let connection = forwarder.connections.get_mut(&key).unwrap();
            connection.snd_window = 0;
            connection.mss = 100;
            queue_send_data(connection, Bytes::from(vec![7u8; 150]));
            connection.snd_nxt
        };
        let update = TcpSegment {
            source: key.remote,
            destination: key.local,
            sequence: 1001,
            acknowledgement,
            flags: ACK,
            window: 1000,
            payload: Bytes::new(),
            mss: None,
            window_scale: None,
            sack_permitted: false,
            sack_blocks: Vec::new(),
        };
        let packets = forwarder.handle_segment(key, update);
        let payloads = packets
            .iter()
            .map(|packet| parse_tcp_packet(packet).unwrap().payload)
            .filter(|payload| !payload.is_empty())
            .collect::<Vec<_>>();
        assert_eq!(payloads.iter().map(Bytes::len).sum::<usize>(), 150);
        assert!(payloads.iter().all(|payload| payload.len() <= 100));
    }

    #[test]
    fn early_payload_and_fin_wait_for_the_local_side() {
        let transport = TestTransport::new(1200);
        let (mut forwarder, _commands, _commands_tx) = test_forwarder(transport, Vec::new());
        let (reply, _response) = oneshot::channel();
        forwarder.begin_dial("100.96.0.2:80".to_string(), reply);
        let key = *forwarder.connections.keys().next().unwrap();
        let connection = forwarder.connections.get_mut(&key).unwrap();

        deliver_local(connection, Bytes::from_static(b"early"));
        connection.remote_fin = true;
        let (tx, mut receiver) = mpsc::unbounded_channel();
        connection.local_tx = Some(tx);
        flush_pending_local(connection);

        match receiver.try_recv().unwrap() {
            LocalCommand::Data(data) => assert_eq!(data, &b"early"[..]),
            LocalCommand::Close => panic!("close arrived before buffered payload"),
        }
        assert!(matches!(receiver.try_recv().unwrap(), LocalCommand::Close));
    }

    #[tokio::test]
    async fn zero_window_is_probed() {
        let transport = TestTransport::new(1200);
        let (mut forwarder, _commands, _commands_tx) = test_forwarder(transport, Vec::new());
        let (reply, _response) = oneshot::channel();
        let packets = forwarder.handle_command(NetworkCommand::Dial {
            target: "100.96.0.2:80".to_string(),
            reply,
        });
        let syn = parse_tcp_packet(&packets[0]).unwrap();
        let key = TcpKey {
            local: syn.source,
            remote: syn.destination,
        };
        let synack = from_peer(key, 1000, syn.sequence.wrapping_add(1), SYN | ACK, &[]);
        forwarder.handle_packet(synack);

        {
            let connection = forwarder.connections.get_mut(&key).unwrap();
            connection.snd_window = 0;
            queue_send_data(connection, Bytes::from_static(&[1]));
            connection.last_probe = Instant::now() - INITIAL_RTO;
        }
        let packets = forwarder.handle_tick();
        let probe = packets
            .iter()
            .map(|packet| parse_tcp_packet(packet).unwrap())
            .find(|segment| segment.flags == ACK)
            .unwrap();
        assert!(probe.payload.is_empty());
    }

    #[tokio::test]
    async fn outbound_segments_respect_peer_mss() {
        let transport = TestTransport::new(1200);
        let (mut forwarder, mut commands, _commands_tx) = test_forwarder(transport, Vec::new());
        let (reply, response) = oneshot::channel();
        let packets = forwarder.handle_command(NetworkCommand::Dial {
            target: "100.96.0.2:443".to_string(),
            reply,
        });
        let syn = parse_tcp_packet(&packets[0]).unwrap();
        let key = TcpKey {
            local: syn.source,
            remote: syn.destination,
        };
        let synack = build_tcp_segment(
            TcpKey {
                local: key.remote,
                remote: key.local,
            },
            1000,
            syn.sequence.wrapping_add(1),
            SYN | ACK,
            &[],
            Some(100),
        );
        forwarder.handle_packet(synack);
        let mut stream = response.await.unwrap().unwrap();
        stream.write_all(&vec![7u8; 250]).await.unwrap();
        let command = tokio::time::timeout(Duration::from_secs(1), commands.recv())
            .await
            .unwrap()
            .unwrap();
        let packets = forwarder.handle_command(command);
        assert_eq!(packets.len(), 3);
        let payloads = packets
            .iter()
            .map(|packet| parse_tcp_packet(packet).unwrap().payload)
            .collect::<Vec<_>>();
        assert_eq!(payloads.iter().map(Bytes::len).sum::<usize>(), 250);
        assert!(payloads.iter().all(|payload| payload.len() <= 100));
    }

    #[test]
    fn remote_listener_binds_tunnel_addresses() {
        let mapping = PortMapping {
            bind: "localhost".to_string(),
            local_port: 8080,
            remote_host: "localhost".to_string(),
            remote_port: 80,
        };
        let listeners = build_listeners(
            &[mapping],
            Some("100.96.0.3".parse().unwrap()),
            Some("2606:4700::3".parse().unwrap()),
        )
        .unwrap();
        assert_eq!(listeners.len(), 1);
        assert_eq!(listeners[0].port, 8080);
        assert_eq!(listeners[0].addresses.len(), 2);
        assert_eq!(listeners[0].target, "localhost:80");
    }

    #[test]
    fn remote_listener_accepts_syn_on_tunnel_address() {
        let mapping = PortMapping {
            bind: "localhost".to_string(),
            local_port: 8080,
            remote_host: "localhost".to_string(),
            remote_port: 80,
        };
        let listeners =
            build_listeners(&[mapping], Some("100.96.0.3".parse().unwrap()), None).unwrap();
        let transport = TestTransport::new(1200);
        let (mut forwarder, _commands, _commands_tx) = test_forwarder(transport, listeners);
        let key = TcpKey {
            local: "100.96.0.3:8080".parse().unwrap(),
            remote: "100.96.0.2:40000".parse().unwrap(),
        };
        let syn = from_peer(key, 500, 0, SYN, b"");
        let response = forwarder.handle_packet(syn.clone());
        assert_eq!(response.len(), 1);
        let synack = parse_tcp_packet(&response[0]).unwrap();
        assert_eq!(synack.flags, SYN | ACK);
        assert_eq!(synack.acknowledgement, 501);

        let duplicate = forwarder.handle_packet(syn);
        assert_eq!(duplicate, response);
    }

    #[test]
    fn l4_backoff_grows_and_success_resets_it() {
        assert_eq!(l4_backoff(1), Duration::from_secs(5));
        assert_eq!(l4_backoff(2), Duration::from_secs(15));
        assert_eq!(l4_backoff(3), Duration::from_secs(60));
        assert_eq!(l4_backoff(9), Duration::from_secs(60));

        let health = L4Health::new(Duration::from_millis(20));
        assert!(health.claim_probe());
        assert!(!health.claim_probe());
        health.record_failure();
        assert!(!health.claim_probe());
        health.record_success();
        assert!(health.claim_probe());
    }
}
