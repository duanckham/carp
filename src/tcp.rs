use crate::hooks;
use crate::masque::{DatagramTransport, HookScope, IpConnection, L4Stream, Proxy, ProxyHooks};
use crate::portfw::PortMapping;
use crate::udp::{checksum, Link};
use crate::{log_info, log_warn, Result};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

const ADVERTISED_WINDOW: u16 = 65_535;
const RETRANSMIT_AFTER: Duration = Duration::from_millis(500);
const MAX_RETRIES: u8 = 6;
const MAX_IDLE: Duration = Duration::from_secs(600);
const MAX_OUT_OF_ORDER: usize = 64;
const MAX_OUT_OF_ORDER_BYTES: usize = 256 * 1024;

static IP_ID: AtomicU16 = AtomicU16::new(1);

enum NetworkCommand {
    Dial {
        target: String,
        reply: oneshot::Sender<Result<tokio::io::DuplexStream>>,
    },
    Write {
        id: u64,
        data: Vec<u8>,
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
            let tunnel = IpConnection::dial_with_mode(
                &self.link.identity,
                &self.link.sni,
                self.link.pin.clone(),
                self.link.endpoint,
                self.link.keepalive,
                self.link.initial_packet_size,
                self.link.http2,
            )
            .await;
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
}

impl TunnelClient {
    pub fn l4(proxy: Arc<Proxy>) -> Arc<Self> {
        Arc::new(Self::L4(proxy))
    }

    pub fn ip(network: Arc<Network>) -> Arc<Self> {
        Arc::new(Self::Ip(network))
    }

    pub async fn dial(&self, target: &str) -> Result<tokio::io::DuplexStream> {
        match self {
            Self::L4(proxy) => {
                let stream = proxy.dial(target).await?;
                Ok(l4_stream_to_duplex(stream))
            }
            Self::Ip(network) => network.dial(target).await,
        }
    }
}

fn l4_stream_to_duplex(stream: L4Stream) -> tokio::io::DuplexStream {
    let (client, server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let (mut reader, mut writer) = stream.split();
        let (mut io_read, mut io_write) = tokio::io::split(server);
        let upstream = async {
            let mut buffer = vec![0u8; 32 * 1024];
            loop {
                match io_read.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if writer.write_all(&buffer[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            writer.finish();
        };
        let downstream = async {
            while let Ok(Some(data)) = reader.read().await {
                if io_write.write_all(&data).await.is_err() {
                    break;
                }
            }
            let _ = io_write.shutdown().await;
        };
        tokio::join!(upstream, downstream);
    });
    client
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
    packet: Vec<u8>,
    sequence_end: u32,
    sent_at: Instant,
    retries: u8,
}

struct Connection {
    id: u64,
    target: String,
    state: ConnectionState,
    iss: u32,
    snd_una: u32,
    snd_nxt: u32,
    snd_window: u16,
    mss: usize,
    send_queue: VecDeque<u8>,
    unacked: VecDeque<SentSegment>,
    rcv_nxt: u32,
    pending_fin: Option<u32>,
    out_of_order: Vec<(u32, Vec<u8>)>,
    remote_fin: bool,
    local_eof: bool,
    fin_sent: bool,
    pending_local_data: Vec<u8>,
    local_tx: Option<mpsc::UnboundedSender<LocalCommand>>,
    pending_dial: Option<oneshot::Sender<Result<tokio::io::DuplexStream>>>,
    last_activity: Instant,
    last_probe: Instant,
}

enum LocalCommand {
    Data(Vec<u8>),
    Close,
}

enum LocalEvent {
    Data { id: u64, data: Vec<u8> },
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
                    let outbound = self.handle_packet(&packet);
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

    fn handle_command(&mut self, command: NetworkCommand) -> Vec<Vec<u8>> {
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
                connection.send_queue.extend(data);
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
    ) -> Vec<Vec<u8>> {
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
            snd_nxt: iss.wrapping_add(1),
            snd_window: ADVERTISED_WINDOW,
            mss,
            send_queue: VecDeque::new(),
            unacked: VecDeque::new(),
            rcv_nxt: 0,
            pending_fin: None,
            out_of_order: Vec::new(),
            remote_fin: false,
            local_eof: false,
            fin_sent: false,
            pending_local_data: Vec::new(),
            local_tx: None,
            pending_dial: Some(reply),
            last_activity: now,
            last_probe: now,
        };
        connection.unacked.push_back(SentSegment {
            packet: syn.clone(),
            sequence_end: iss.wrapping_add(1),
            sent_at: now,
            retries: 0,
        });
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

    fn send_all(&self, packets: Vec<Vec<u8>>) -> Result<()> {
        for packet in packets {
            self.datagrams.send_packet(&packet)?;
        }
        Ok(())
    }

    fn handle_packet(&mut self, packet: &[u8]) -> Vec<Vec<u8>> {
        let Some(segment) = parse_tcp_packet(packet) else {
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
                    if let Some(front) = existing.unacked.front() {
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

    fn accept_syn(
        &mut self,
        key: TcpKey,
        listener: &Listener,
        segment: TcpSegment,
    ) -> Vec<Vec<u8>> {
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
        let mut connection = Connection {
            id,
            target: listener.target.clone(),
            state: ConnectionState::SynReceived,
            iss,
            snd_una: iss,
            snd_nxt: iss.wrapping_add(1),
            snd_window: segment.window,
            mss,
            send_queue: VecDeque::new(),
            unacked: VecDeque::new(),
            rcv_nxt: segment.sequence.wrapping_add(1),
            pending_fin: None,
            out_of_order: Vec::new(),
            remote_fin: false,
            local_eof: false,
            fin_sent: false,
            pending_local_data: Vec::new(),
            local_tx: None,
            pending_dial: None,
            last_activity: now,
            last_probe: now,
        };
        connection.unacked.push_back(SentSegment {
            packet: synack.clone(),
            sequence_end: iss.wrapping_add(1),
            sent_at: now,
            retries: 0,
        });
        self.connections.insert(key, connection);
        self.by_id.insert(id, key);
        vec![synack]
    }

    fn handle_segment(&mut self, key: TcpKey, segment: TcpSegment) -> Vec<Vec<u8>> {
        let mut outbound = Vec::new();
        let mut reset = false;
        let mut start_local = None;
        let mut handshake_ack = false;
        {
            let Some(connection) = self.connections.get_mut(&key) else {
                return Vec::new();
            };
            connection.last_activity = Instant::now();

            if connection.state == ConnectionState::SynSent {
                if segment.flags & (SYN | ACK) != SYN | ACK
                    || segment.acknowledgement != connection.iss.wrapping_add(1)
                {
                    reset = true;
                } else {
                    connection.snd_una = segment.acknowledgement;
                    connection.unacked.pop_front();
                    connection.snd_window = segment.window;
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
                    if !seq_after(connection.snd_una, segment.acknowledgement) {
                        connection.snd_window = segment.window;
                    }
                    if seq_after(segment.acknowledgement, connection.snd_una) {
                        connection.snd_una = segment.acknowledgement;
                        while let Some(front) = connection.unacked.front() {
                            if seq_at_or_after(connection.snd_una, front.sequence_end) {
                                connection.unacked.pop_front();
                            } else {
                                break;
                            }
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
                    }
                }
            }

            if !reset {
                let mut received = handshake_ack;
                if !segment.payload.is_empty() {
                    if segment.sequence == connection.rcv_nxt {
                        deliver_local(connection, &segment.payload);
                        connection.rcv_nxt = connection
                            .rcv_nxt
                            .wrapping_add(segment.payload.len() as u32);
                        drain_out_of_order(connection);
                        received = true;
                    } else if seq_after(segment.sequence, connection.rcv_nxt) {
                        let duplicate = connection
                            .out_of_order
                            .iter()
                            .any(|(sequence, _)| *sequence == segment.sequence);
                        let bytes = connection
                            .out_of_order
                            .iter()
                            .map(|(_, data)| data.len())
                            .sum::<usize>();
                        if !duplicate
                            && connection.out_of_order.len() < MAX_OUT_OF_ORDER
                            && bytes + segment.payload.len() <= MAX_OUT_OF_ORDER_BYTES
                        {
                            connection
                                .out_of_order
                                .push((segment.sequence, segment.payload.clone()));
                        }
                        received = true;
                    } else {
                        let offset = connection.rcv_nxt.wrapping_sub(segment.sequence) as usize;
                        if offset < segment.payload.len() {
                            deliver_local(connection, &segment.payload[offset..]);
                            connection.rcv_nxt = connection
                                .rcv_nxt
                                .wrapping_add((segment.payload.len() - offset) as u32);
                            drain_out_of_order(connection);
                        }
                        received = true;
                    }
                }
                if segment.flags & FIN != 0 {
                    let fin = segment.sequence.wrapping_add(segment.payload.len() as u32);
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
                    outbound.push(build_tcp_segment(
                        key,
                        connection.snd_nxt,
                        connection.rcv_nxt,
                        ACK,
                        &[],
                        None,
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
                Ok(stream) => local_connection_loop(stream, id, events, rx).await,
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

    fn handle_local_event(&mut self, event: LocalEvent) -> Vec<Vec<u8>> {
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
                connection.send_queue.extend(data);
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

    fn service_connection(&mut self, key: TcpKey) -> Vec<Vec<u8>> {
        let Some(connection) = self.connections.get_mut(&key) else {
            return Vec::new();
        };
        if connection.state != ConnectionState::Established {
            return Vec::new();
        }
        let mut outbound = Vec::new();
        loop {
            let outstanding = connection.snd_nxt.wrapping_sub(connection.snd_una);
            let window = u32::from(connection.snd_window);
            if window == 0 || outstanding >= window {
                break;
            }
            if connection.send_queue.is_empty() {
                if connection.local_eof && !connection.fin_sent {
                    let sequence = connection.snd_nxt;
                    let packet =
                        build_tcp_segment(key, sequence, connection.rcv_nxt, FIN | ACK, &[], None);
                    connection.snd_nxt = connection.snd_nxt.wrapping_add(1);
                    connection.unacked.push_back(SentSegment {
                        packet: packet.clone(),
                        sequence_end: connection.snd_nxt,
                        sent_at: Instant::now(),
                        retries: 0,
                    });
                    connection.fin_sent = true;
                    outbound.push(packet);
                }
                break;
            }
            let allowance = (window - outstanding) as usize;
            let length = connection
                .send_queue
                .len()
                .min(connection.mss)
                .min(allowance);
            if length == 0 {
                break;
            }
            let payload = connection.send_queue.drain(..length).collect::<Vec<_>>();
            let sequence = connection.snd_nxt;
            let packet =
                build_tcp_segment(key, sequence, connection.rcv_nxt, PSH | ACK, &payload, None);
            connection.snd_nxt = connection.snd_nxt.wrapping_add(length as u32);
            connection.unacked.push_back(SentSegment {
                packet: packet.clone(),
                sequence_end: connection.snd_nxt,
                sent_at: Instant::now(),
                retries: 0,
            });
            outbound.push(packet);
        }
        outbound
    }

    fn handle_tick(&mut self) -> Vec<Vec<u8>> {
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
            if connection.snd_window == 0
                && (!connection.send_queue.is_empty()
                    || (connection.local_eof && !connection.fin_sent))
                && now.duration_since(connection.last_probe) >= RETRANSMIT_AFTER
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
            if let Some(front) = connection.unacked.front_mut() {
                if now.duration_since(front.sent_at) >= RETRANSMIT_AFTER {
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

    fn reset_packet(&self, key: TcpKey) -> Option<Vec<u8>> {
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
    Data(Vec<u8>),
    Eof,
    Failed(String),
}

fn deliver_local(connection: &mut Connection, data: &[u8]) {
    if let Some(tx) = &connection.local_tx {
        let _ = tx.send(LocalCommand::Data(data.to_vec()));
    } else {
        connection.pending_local_data.extend_from_slice(data);
    }
}

fn flush_pending_local(connection: &mut Connection) {
    let Some(tx) = &connection.local_tx else {
        return;
    };
    if !connection.pending_local_data.is_empty() {
        let _ = tx.send(LocalCommand::Data(std::mem::take(
            &mut connection.pending_local_data,
        )));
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
    while let Some(index) = connection
        .out_of_order
        .iter()
        .position(|(sequence, _)| *sequence == connection.rcv_nxt)
    {
        let (_, data) = connection.out_of_order.remove(index);
        deliver_local(connection, &data);
        connection.rcv_nxt = connection.rcv_nxt.wrapping_add(data.len() as u32);
    }
    consume_fin(connection);
}

async fn local_connection_loop(
    stream: TcpStream,
    id: u64,
    events: mpsc::UnboundedSender<LocalEvent>,
    mut commands: mpsc::UnboundedReceiver<LocalCommand>,
) {
    let (mut read, mut write) = tokio::io::split(stream);
    let mut buffer = vec![0u8; 16 * 1024];
    let mut read_open = true;
    let mut write_open = true;
    while read_open || write_open {
        tokio::select! {
            read_result = read.read(&mut buffer), if read_open => {
                match read_result {
                    Ok(0) => {
                        read_open = false;
                        let _ = events.send(LocalEvent::Eof { id });
                    }
                    Ok(n) => {
                        let _ = events.send(LocalEvent::Data {
                            id,
                            data: buffer[..n].to_vec(),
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
    let mut buffer = vec![0u8; 16 * 1024];
    let mut read_open = true;
    let mut write_open = true;
    while read_open || write_open {
        tokio::select! {
            read_result = read.read(&mut buffer), if read_open => {
                match read_result {
                    Ok(0) => {
                        read_open = false;
                        let _ = commands.send(NetworkCommand::CloseWrite { id });
                    }
                    Ok(n) => {
                        if commands
                            .send(NetworkCommand::Write {
                                id,
                                data: buffer[..n].to_vec(),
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
    payload: Vec<u8>,
    mss: Option<u16>,
}

fn parse_tcp_packet(packet: &[u8]) -> Option<TcpSegment> {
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
            let tcp = &packet[header_len..total_len];
            if !valid_tcp_checksum(source.ip(), destination.ip(), tcp) {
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
            let tcp = &packet[40..end];
            if !valid_tcp_checksum(source, destination, tcp) {
                return None;
            }
            parse_tcp_segment(source, destination, tcp)
        }
        _ => None,
    }
}

fn parse_tcp_segment(source: IpAddr, destination: IpAddr, tcp: &[u8]) -> Option<TcpSegment> {
    if tcp.len() < 20 {
        return None;
    }
    let header_len = usize::from(tcp[12] >> 4) * 4;
    if header_len < 20 || header_len > tcp.len() {
        return None;
    }
    let flags = tcp[13];
    let mss = if flags & SYN != 0 {
        parse_mss(&tcp[20..header_len])
    } else {
        None
    };
    Some(TcpSegment {
        source: SocketAddr::new(source, u16::from_be_bytes([tcp[0], tcp[1]])),
        destination: SocketAddr::new(destination, u16::from_be_bytes([tcp[2], tcp[3]])),
        sequence: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        acknowledgement: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags,
        window: u16::from_be_bytes([tcp[14], tcp[15]]),
        payload: tcp[header_len..].to_vec(),
        mss,
    })
}

fn parse_mss(options: &[u8]) -> Option<u16> {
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
        let length = *options.get(offset + 1)? as usize;
        if length < 2 || offset + length > options.len() {
            break;
        }
        if kind == 2 && length == 4 {
            return Some(u16::from_be_bytes([
                options[offset + 2],
                options[offset + 3],
            ]));
        }
        offset += length;
    }
    None
}

fn build_rst_for(key: &TcpKey, segment: &TcpSegment) -> Option<Vec<u8>> {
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
) -> Vec<u8> {
    let options = if flags & SYN != 0 {
        let mss = mss.unwrap_or(536);
        vec![2, 4, (mss >> 8) as u8, mss as u8]
    } else {
        Vec::new()
    };
    let tcp_header_len = 20 + options.len();
    let tcp_len = tcp_header_len + payload.len();
    let mut tcp = vec![0u8; tcp_len];
    tcp[0..2].copy_from_slice(&key.local.port().to_be_bytes());
    tcp[2..4].copy_from_slice(&key.remote.port().to_be_bytes());
    tcp[4..8].copy_from_slice(&sequence.to_be_bytes());
    tcp[8..12].copy_from_slice(&acknowledgement.to_be_bytes());
    tcp[12] = ((tcp_header_len / 4) as u8) << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&ADVERTISED_WINDOW.to_be_bytes());
    tcp[20..tcp_header_len].copy_from_slice(&options);
    tcp[tcp_header_len..].copy_from_slice(payload);
    let pseudo = pseudo_header(key.local.ip(), key.remote.ip(), tcp_len);
    let mut checksum_input = pseudo;
    checksum_input.extend_from_slice(&tcp);
    let tcp_checksum = checksum(&checksum_input);
    tcp[16..18].copy_from_slice(&tcp_checksum.to_be_bytes());

    match (key.local.ip(), key.remote.ip()) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let total_len = 20 + tcp_len;
            let mut packet = vec![0u8; total_len];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            let id = IP_ID.fetch_add(1, Ordering::Relaxed);
            packet[4..6].copy_from_slice(&id.to_be_bytes());
            packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
            packet[8] = 64;
            packet[9] = 6;
            packet[12..16].copy_from_slice(&source.octets());
            packet[16..20].copy_from_slice(&destination.octets());
            let header_checksum = checksum(&packet[..20]);
            packet[10..12].copy_from_slice(&header_checksum.to_be_bytes());
            packet[20..].copy_from_slice(&tcp);
            packet
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            let mut packet = vec![0u8; 40 + tcp_len];
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
            packet[6] = 6;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&source.octets());
            packet[24..40].copy_from_slice(&destination.octets());
            packet[40..].copy_from_slice(&tcp);
            packet
        }
        _ => Vec::new(),
    }
}

fn valid_tcp_checksum(source: IpAddr, destination: IpAddr, tcp: &[u8]) -> bool {
    let mut input = pseudo_header(source, destination, tcp.len());
    input.extend_from_slice(tcp);
    checksum(&input) == 0
}

fn pseudo_header(source: IpAddr, destination: IpAddr, tcp_len: usize) -> Vec<u8> {
    let mut pseudo = Vec::with_capacity(40);
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            pseudo.extend_from_slice(&source.octets());
            pseudo.extend_from_slice(&destination.octets());
            pseudo.push(0);
            pseudo.push(6);
            pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            pseudo.extend_from_slice(&source.octets());
            pseudo.extend_from_slice(&destination.octets());
            pseudo.extend_from_slice(&(tcp_len as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 6]);
        }
        _ => {}
    }
    pseudo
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
    ) -> Vec<u8> {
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
    }

    #[test]
    fn builds_and_parses_ipv6_tcp_packets() {
        let key = TcpKey {
            local: "[2606:4700::3]:443".parse().unwrap(),
            remote: "[2606:4700::2]:40001".parse().unwrap(),
        };
        let packet = build_tcp_segment(key, 7, 9, PSH | ACK, b"hello", None);
        let segment = parse_tcp_packet(&packet).unwrap();
        assert_eq!(segment.payload, b"hello");
        assert_eq!(segment.flags, PSH | ACK);
    }

    #[test]
    fn detects_corrupt_tcp_packets() {
        let key = TcpKey {
            local: "100.96.0.3:8080".parse().unwrap(),
            remote: "100.96.0.2:40000".parse().unwrap(),
        };
        let mut packet = build_tcp_segment(key, 1, 2, ACK, b"payload", None);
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
        let packets = forwarder.handle_packet(&synack);
        assert_eq!(packets.len(), 1);
        let ack = parse_tcp_packet(&packets[0]).unwrap();
        assert_eq!(ack.flags, ACK);
        assert_eq!(ack.acknowledgement, 1001);

        let mut stream = response.await.unwrap().unwrap();
        stream.write_all(b"hello").await.unwrap();
        let command = tokio::time::timeout(Duration::from_secs(1), commands.recv())
            .await
            .unwrap()
            .unwrap();
        let packets = forwarder.handle_command(command);
        assert_eq!(packets.len(), 1);
        let outgoing = parse_tcp_packet(&packets[0]).unwrap();
        assert_eq!(outgoing.payload, b"hello");

        let data_ack = from_peer(
            key,
            1001,
            outgoing
                .sequence
                .wrapping_add(outgoing.payload.len() as u32),
            ACK,
            &[],
        );
        forwarder.handle_packet(&data_ack);
        let incoming = from_peer(
            key,
            1001,
            outgoing
                .sequence
                .wrapping_add(outgoing.payload.len() as u32),
            PSH | ACK,
            b"world",
        );
        let packets = forwarder.handle_packet(&incoming);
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
        let packets = forwarder.handle_packet(&fin);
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
        connection.unacked.front_mut().unwrap().sent_at = Instant::now() - RETRANSMIT_AFTER;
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
        forwarder.handle_packet(&synack);

        let data = from_peer(key, 1001, syn.sequence.wrapping_add(1), PSH | ACK, b"abc");
        let packets = forwarder.handle_packet(&data);
        assert_eq!(parse_tcp_packet(&packets[0]).unwrap().acknowledgement, 1004);
        let packets = forwarder.handle_packet(&data);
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
        forwarder.handle_packet(&synack);

        let acknowledgement = {
            let connection = forwarder.connections.get_mut(&key).unwrap();
            connection.snd_window = 0;
            connection.mss = 100;
            connection.send_queue.extend(std::iter::repeat_n(7u8, 150));
            connection.snd_nxt
        };
        let update = TcpSegment {
            source: key.remote,
            destination: key.local,
            sequence: 1001,
            acknowledgement,
            flags: ACK,
            window: 1000,
            payload: Vec::new(),
            mss: None,
        };
        let packets = forwarder.handle_segment(key, update);
        let payloads = packets
            .iter()
            .map(|packet| parse_tcp_packet(packet).unwrap().payload)
            .filter(|payload| !payload.is_empty())
            .collect::<Vec<_>>();
        assert_eq!(payloads.iter().map(Vec::len).sum::<usize>(), 150);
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

        deliver_local(connection, b"early");
        connection.remote_fin = true;
        let (tx, mut receiver) = mpsc::unbounded_channel();
        connection.local_tx = Some(tx);
        flush_pending_local(connection);

        match receiver.try_recv().unwrap() {
            LocalCommand::Data(data) => assert_eq!(data, b"early"),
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
        forwarder.handle_packet(&synack);

        {
            let connection = forwarder.connections.get_mut(&key).unwrap();
            connection.snd_window = 0;
            connection.send_queue.push_back(1);
            connection.last_probe = Instant::now() - RETRANSMIT_AFTER;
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
        forwarder.handle_packet(&synack);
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
        assert_eq!(payloads.iter().map(Vec::len).sum::<usize>(), 250);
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
        let response = forwarder.handle_packet(&syn);
        assert_eq!(response.len(), 1);
        let synack = parse_tcp_packet(&response[0]).unwrap();
        assert_eq!(synack.flags, SYN | ACK);
        assert_eq!(synack.acknowledgement, 501);

        let duplicate = forwarder.handle_packet(&syn);
        assert_eq!(duplicate, response);
    }
}
