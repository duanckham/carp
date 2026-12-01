use crate::buffer::BufferPool;
use crate::keys::Identity;
use crate::masque::{DatagramTransport, DialOptions, IpConnection, IpDatagrams, TransportHealth};
use crate::Result;
use bytes::Bytes;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, RwLock};

struct Flow {
    remote: SocketAddr,
    source_port: u16,
    last_activity: Instant,
    sender: mpsc::Sender<Bytes>,
}

struct FlowTable {
    flows: HashMap<u64, Flow>,
    by_endpoint: HashMap<(SocketAddr, u16), u64>,
    next_port: u16,
}

impl FlowTable {
    fn new() -> Self {
        Self {
            flows: HashMap::new(),
            by_endpoint: HashMap::new(),
            next_port: 40_000,
        }
    }

    fn allocate_port(&mut self) -> Option<u16> {
        for _ in 40_000..=60_000 {
            let port = self.next_port;
            self.next_port = if port >= 60_000 { 40_000 } else { port + 1 };
            if !self.flows.values().any(|flow| flow.source_port == port) {
                return Some(port);
            }
        }
        None
    }

    fn remove(&mut self, subscription: u64) -> Option<Flow> {
        let flow = self.flows.remove(&subscription)?;
        self.by_endpoint.remove(&(flow.remote, flow.source_port));
        Some(flow)
    }

    fn insert(&mut self, subscription: u64, flow: Flow) {
        self.by_endpoint
            .insert((flow.remote, flow.source_port), subscription);
        self.flows.insert(subscription, flow);
    }
}

#[derive(Clone)]
pub struct Link {
    pub identity: Identity,
    pub sni: String,
    pub pin: Option<Vec<u8>>,
    pub endpoint: SocketAddr,
    pub endpoints: Vec<SocketAddr>,
    pub fallback_endpoints: Vec<SocketAddr>,
    pub transport_health: Arc<TransportHealth>,
    pub keepalive: Duration,
    pub initial_packet_size: u16,
    pub reconnect_delay: Duration,
    pub http2: bool,
}

impl Link {
    pub async fn dial(&self) -> Result<IpConnection> {
        let endpoints = if self.endpoints.is_empty() {
            std::slice::from_ref(&self.endpoint)
        } else {
            self.endpoints.as_slice()
        };
        IpConnection::dial_with_fallback(
            DialOptions {
                identity: &self.identity,
                server_name: &self.sni,
                pinned: self.pin.clone(),
                keepalive: self.keepalive,
                initial_packet_size: self.initial_packet_size,
                http2: self.http2,
            },
            endpoints,
            &self.fallback_endpoints,
            &self.transport_health,
        )
        .await
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct FragmentKey {
    source: Ipv4Addr,
    destination: Ipv4Addr,
    identification: u16,
    protocol: u8,
}

struct FragmentSet {
    header: Bytes,
    payload_len: Option<usize>,
    parts: BTreeMap<usize, Bytes>,
    have_bytes: usize,
    updated: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct FragmentKeyV6 {
    source: Ipv6Addr,
    destination: Ipv6Addr,
    identification: u32,
    next_header: u8,
}

struct FragmentSetV6 {
    base: Bytes,
    payload_len: Option<usize>,
    parts: BTreeMap<usize, Bytes>,
    have_bytes: usize,
    updated: Instant,
}

const MAX_REASSEMBLY_AGE: Duration = Duration::from_secs(30);
const MAX_REASSEMBLY_SETS: usize = 128;
const MAX_REASSEMBLY_PARTS: usize = 256;
const MAX_REASSEMBLY_BYTES: usize = 256 * 1024;
const SMALL_FRAGMENT_COPY_LIMIT: usize = 4 * 1024;
const LARGE_DATAGRAM_PIN_LIMIT: usize = 32 * 1024;

fn udp_packet_pool() -> &'static Arc<BufferPool> {
    static POOL: OnceLock<Arc<BufferPool>> = OnceLock::new();
    POOL.get_or_init(|| BufferPool::new(256, 2048))
}

pub struct UdpTunnel {
    datagrams: RwLock<Option<Arc<DatagramTransport>>>,
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
    flows: Mutex<FlowTable>,
    next_subscription: AtomicU64,
    idle_timeout: Option<Duration>,
    fragments: Mutex<HashMap<FragmentKey, FragmentSet>>,
    fragments_v6: Mutex<HashMap<FragmentKeyV6, FragmentSetV6>>,
    link: Option<Link>,
}

impl UdpTunnel {
    pub fn new(datagrams: Arc<IpDatagrams>, ipv4: &str, ipv6: &str) -> Self {
        Self::with_link(datagrams, ipv4, ipv6, None, Some(Duration::from_secs(60)))
    }

    pub fn with_link(
        datagrams: Arc<IpDatagrams>,
        ipv4: &str,
        ipv6: &str,
        link: Option<Link>,
        idle_timeout: Option<Duration>,
    ) -> Self {
        Self::with_transport_link(
            Arc::new(DatagramTransport::H3(datagrams)),
            ipv4,
            ipv6,
            link,
            idle_timeout,
        )
    }

    pub fn with_transport_link(
        datagrams: Arc<DatagramTransport>,
        ipv4: &str,
        ipv6: &str,
        link: Option<Link>,
        idle_timeout: Option<Duration>,
    ) -> Self {
        Self::build(Some(datagrams), ipv4, ipv6, link, idle_timeout)
    }

    pub fn retrying(ipv4: &str, ipv6: &str, link: Link, idle_timeout: Option<Duration>) -> Self {
        Self::build(None, ipv4, ipv6, Some(link), idle_timeout)
    }

    fn build(
        datagrams: Option<Arc<DatagramTransport>>,
        ipv4: &str,
        ipv6: &str,
        link: Option<Link>,
        idle_timeout: Option<Duration>,
    ) -> Self {
        Self {
            datagrams: RwLock::new(datagrams),
            local_v4: ipv4
                .parse()
                .ok()
                .filter(|ip: &Ipv4Addr| !ip.is_unspecified()),
            local_v6: ipv6
                .parse()
                .ok()
                .filter(|ip: &Ipv6Addr| !ip.is_unspecified()),
            flows: Mutex::new(FlowTable::new()),
            next_subscription: AtomicU64::new(1),
            idle_timeout,
            fragments: Mutex::new(HashMap::new()),
            fragments_v6: Mutex::new(HashMap::new()),
            link,
        }
    }

    pub fn has_family(&self, remote: IpAddr) -> bool {
        match remote {
            IpAddr::V4(_) => self.local_v4.is_some(),
            IpAddr::V6(_) => self.local_v6.is_some(),
        }
    }

    pub fn subscribe(&self, remote: SocketAddr) -> Option<(u64, mpsc::Receiver<Bytes>)> {
        let (sender, receiver) = mpsc::channel(64);
        let subscription = self.next_subscription.fetch_add(1, Ordering::Relaxed);
        let mut flows = self.flows.lock().unwrap();
        let source_port = flows.allocate_port()?;
        flows.insert(
            subscription,
            Flow {
                remote,
                source_port,
                last_activity: Instant::now(),
                sender,
            },
        );
        Some((subscription, receiver))
    }

    pub fn unsubscribe(&self, subscription: u64) {
        let mut flows = self.flows.lock().unwrap();
        flows.remove(subscription);
    }

    pub fn send(&self, subscription: u64, payload: &[u8]) -> Result<()> {
        let mut flows = self.flows.lock().unwrap();
        let flow = flows
            .flows
            .get_mut(&subscription)
            .ok_or("UDP flow is not registered")?;
        let remote = flow.remote;
        let source_port = flow.source_port;
        flow.last_activity = Instant::now();
        drop(flows);
        let packet = match (remote.ip(), self.local_v4, self.local_v6) {
            (IpAddr::V4(dst), Some(src), _) => {
                build_ipv4_udp(src, dst, source_port, remote.port(), payload)
            }
            (IpAddr::V6(dst), _, Some(src)) => {
                build_ipv6_udp(src, dst, source_port, remote.port(), payload)
            }
            _ => return Err("tunnel has no address for this family".into()),
        };
        let datagrams = self
            .datagrams
            .try_read()
            .map_err(|_| "UDP tunnel is reconnecting")?;
        let datagrams = datagrams.as_ref().ok_or("UDP tunnel is reconnecting")?;
        let max_packet = datagrams.max_packet_size();
        let fragments = if packet.len() > max_packet {
            match remote.ip() {
                IpAddr::V4(_) => fragment_ipv4(&packet, max_packet)?,
                IpAddr::V6(_) => fragment_ipv6(&packet, max_packet)?,
            }
        } else {
            vec![packet]
        };
        for fragment in fragments {
            datagrams.send_packet(&fragment)?;
        }
        Ok(())
    }

    pub async fn run(self: Arc<Self>) {
        let cleanup_period = self
            .idle_timeout
            .unwrap_or(Duration::from_secs(1))
            .min(Duration::from_secs(1))
            .max(Duration::from_millis(100));
        let mut cleanup = tokio::time::interval(cleanup_period);
        loop {
            let datagrams = {
                let guard = self.datagrams.read().await;
                guard.clone()
            };
            let Some(datagrams) = datagrams else {
                if !self.reconnect().await {
                    break;
                }
                continue;
            };
            let packet = tokio::select! {
                _ = cleanup.tick() => {
                    self.expire_idle();
                    continue;
                }
                result = datagrams.recv_packet() => {
                    match result {
                        Ok(packet) => packet,
                        Err(_) => {
                            *self.datagrams.write().await = None;
                            if !self.reconnect().await {
                                break;
                            }
                            continue;
                        }
                    }
                }
            };
            let Some(packet) = self.reassemble_inbound(packet) else {
                continue;
            };
            let Some((remote, destination_port, payload)) = parse_udp_detailed_bytes(&packet)
            else {
                continue;
            };
            let sender = {
                let mut flows = self.flows.lock().unwrap();
                let Some(subscription) =
                    flows.by_endpoint.get(&(remote, destination_port)).copied()
                else {
                    continue;
                };
                match flows.flows.get_mut(&subscription) {
                    Some(flow) => {
                        flow.last_activity = Instant::now();
                        Some(flow.sender.clone())
                    }
                    None => None,
                }
            };
            if let Some(sender) = sender {
                let _ = sender.try_send(payload);
            }
        }
    }

    fn expire_idle(&self) {
        let now = Instant::now();
        if let Some(timeout) = self.idle_timeout {
            let mut flows = self.flows.lock().unwrap();
            let expired = flows
                .flows
                .iter()
                .filter(|(_, flow)| now.duration_since(flow.last_activity) >= timeout)
                .map(|(subscription, _)| *subscription)
                .collect::<Vec<_>>();
            for subscription in expired {
                flows.remove(subscription);
            }
        }
        let mut fragments = self.fragments.lock().unwrap();
        fragments.retain(|_, set| now.duration_since(set.updated) < MAX_REASSEMBLY_AGE);
        let mut fragments = self.fragments_v6.lock().unwrap();
        fragments.retain(|_, set| now.duration_since(set.updated) < MAX_REASSEMBLY_AGE);
    }

    fn reassemble_inbound(&self, packet: Bytes) -> Option<Bytes> {
        if !is_fragmented_ipv4(&packet) && !is_fragmented_ipv6(&packet) {
            return Some(packet);
        }
        let packet = reassemble_ipv4(packet, &self.fragments)?;
        let packet = reassemble_ipv6(packet, &self.fragments_v6)?;
        Some(packet)
    }

    async fn reconnect(&self) -> bool {
        let Some(link) = &self.link else {
            return false;
        };
        tokio::time::sleep(link.reconnect_delay).await;
        match link.dial().await {
            Ok(tunnel) => {
                let (datagrams, mut capsules) = tunnel.split();
                tokio::spawn(
                    async move { while let Ok(Some(_)) = capsules.next_capsule().await {} },
                );
                *self.datagrams.write().await = Some(Arc::new(datagrams));
                crate::log_info!("UDP tunnel reconnected");
                true
            }
            Err(err) => {
                crate::log_warn!("UDP tunnel reconnect failed: {err}");
                true
            }
        }
    }
}

fn is_fragmented_ipv4(packet: &[u8]) -> bool {
    packet.len() >= 20
        && packet[0] >> 4 == 4
        && u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0
}

fn is_fragmented_ipv6(packet: &[u8]) -> bool {
    packet.len() >= 40 && packet[0] >> 4 == 6 && packet[6] == 44
}

fn fragment_bytes(packet: &Bytes, start: usize, end: usize) -> Bytes {
    let data = packet.slice(start..end);
    if data.len() <= SMALL_FRAGMENT_COPY_LIMIT && packet.len() > LARGE_DATAGRAM_PIN_LIMIT {
        Bytes::copy_from_slice(&data)
    } else {
        data
    }
}

fn reassemble_ipv4(
    packet: Bytes,
    fragments: &Mutex<HashMap<FragmentKey, FragmentSet>>,
) -> Option<Bytes> {
    if !is_fragmented_ipv4(&packet) {
        return Some(packet);
    }
    let header_len = ((packet[0] & 0x0f) as usize) * 4;
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if header_len < 20
        || header_len > packet.len()
        || total_len < header_len
        || total_len > packet.len()
    {
        return None;
    }
    let flags_offset = u16::from_be_bytes([packet[6], packet[7]]);
    let offset = usize::from(flags_offset & 0x1fff) * 8;
    let more = flags_offset & 0x2000 != 0;
    let data = fragment_bytes(&packet, header_len, total_len);
    if offset.checked_add(data.len())? > 65_535 {
        return None;
    }
    let key = FragmentKey {
        source: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        destination: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
        identification: u16::from_be_bytes([packet[4], packet[5]]),
        protocol: packet[9],
    };
    let now = Instant::now();
    let mut fragments = fragments.lock().unwrap();
    if !fragments.contains_key(&key) && fragments.len() >= MAX_REASSEMBLY_SETS {
        return None;
    }
    let set = fragments.entry(key).or_insert_with(|| FragmentSet {
        header: Bytes::new(),
        payload_len: None,
        parts: BTreeMap::new(),
        have_bytes: 0,
        updated: now,
    });
    set.updated = now;
    if offset == 0 {
        set.header = fragment_bytes(&packet, 0, header_len);
    }
    if !more {
        set.payload_len = Some(offset + data.len());
    }
    if !set.parts.contains_key(&offset) {
        if set.parts.len() >= MAX_REASSEMBLY_PARTS
            || set.have_bytes + data.len() > MAX_REASSEMBLY_BYTES
        {
            fragments.remove(&key);
            return None;
        }
        set.have_bytes += data.len();
        set.parts.insert(offset, data);
    }
    let payload_len = set.payload_len?;
    if set.header.is_empty() {
        return None;
    }
    let mut position = 0usize;
    for (offset, data) in &set.parts {
        if *offset != position {
            return None;
        }
        position += data.len();
        if position >= payload_len {
            break;
        }
    }
    if position < payload_len {
        return None;
    }
    let set = fragments.remove(&key)?;
    let header_len = set.header.len();
    let total_len = header_len
        .checked_add(payload_len)
        .filter(|len| *len <= 65_535)?;
    let mut packet = udp_packet_pool().acquire();
    let packet_buf = packet.as_mut_buf();
    packet_buf.extend_from_slice(&set.header);
    packet_buf[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet_buf[6..8].fill(0);
    packet_buf[10..12].fill(0);
    for data in set.parts.values() {
        let remaining = total_len - packet_buf.len();
        if remaining == 0 {
            break;
        }
        packet_buf.extend_from_slice(&data[..data.len().min(remaining)]);
    }
    if packet_buf.len() < total_len {
        return None;
    }
    let checksum = checksum(&packet_buf[..header_len]);
    packet_buf[10..12].copy_from_slice(&checksum.to_be_bytes());
    Some(packet.into_bytes())
}

fn reassemble_ipv6(
    packet: Bytes,
    fragments: &Mutex<HashMap<FragmentKeyV6, FragmentSetV6>>,
) -> Option<Bytes> {
    if !is_fragmented_ipv6(&packet) {
        return Some(packet);
    }
    let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let end = 40usize.checked_add(payload_len)?;
    if end < 48 || end > packet.len() || packet.len() < 48 {
        return None;
    }
    let flags_offset = u16::from_be_bytes([packet[42], packet[43]]);
    let offset = usize::from(flags_offset >> 3) * 8;
    let more = flags_offset & 1 != 0;
    let next_header = packet[40];
    let data = fragment_bytes(&packet, 48, end);
    if offset.checked_add(data.len())? > 65_535 {
        return None;
    }
    let mut source = [0u8; 16];
    source.copy_from_slice(&packet[8..24]);
    let mut destination = [0u8; 16];
    destination.copy_from_slice(&packet[24..40]);
    let key = FragmentKeyV6 {
        source: Ipv6Addr::from(source),
        destination: Ipv6Addr::from(destination),
        identification: u32::from_be_bytes([packet[44], packet[45], packet[46], packet[47]]),
        next_header,
    };
    let now = Instant::now();
    let mut fragments = fragments.lock().unwrap();
    if !fragments.contains_key(&key) && fragments.len() >= MAX_REASSEMBLY_SETS {
        return None;
    }
    let set = fragments.entry(key).or_insert_with(|| FragmentSetV6 {
        base: Bytes::new(),
        payload_len: None,
        parts: BTreeMap::new(),
        have_bytes: 0,
        updated: now,
    });
    set.updated = now;
    if offset == 0 {
        set.base = fragment_bytes(&packet, 0, 40);
    }
    if !more {
        set.payload_len = Some(offset + data.len());
    }
    if !set.parts.contains_key(&offset) {
        if set.parts.len() >= MAX_REASSEMBLY_PARTS
            || set.have_bytes + data.len() > MAX_REASSEMBLY_BYTES
        {
            fragments.remove(&key);
            return None;
        }
        set.have_bytes += data.len();
        set.parts.insert(offset, data);
    }
    let payload_len = set.payload_len?;
    if set.base.is_empty() {
        return None;
    }
    let mut position = 0usize;
    for (offset, data) in &set.parts {
        if *offset != position {
            return None;
        }
        position += data.len();
        if position >= payload_len {
            break;
        }
    }
    if position < payload_len {
        return None;
    }
    let set = fragments.remove(&key)?;
    if payload_len > 65_535 {
        return None;
    }
    let mut packet = udp_packet_pool().acquire();
    let packet_buf = packet.as_mut_buf();
    packet_buf.extend_from_slice(&set.base);
    packet_buf[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    packet_buf[6] = next_header;
    for data in set.parts.values() {
        let remaining = payload_len - (packet_buf.len() - 40);
        if remaining == 0 {
            break;
        }
        packet_buf.extend_from_slice(&data[..data.len().min(remaining)]);
    }
    (packet_buf.len() == 40 + payload_len).then(|| packet.into_bytes())
}

fn fragment_ipv4(packet: &[u8], max_packet: usize) -> Result<Vec<Bytes>> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return Err("cannot fragment a non-IPv4 packet".into());
    }
    let header_len = ((packet[0] & 0x0f) as usize) * 4;
    if header_len < 20 || header_len > packet.len() || max_packet <= header_len + 8 {
        return Err("IPv4 packet cannot be fragmented within the tunnel MTU".into());
    }
    let max_payload = (max_packet - header_len) & !7;
    if max_payload == 0 {
        return Err("IPv4 fragment payload would be empty".into());
    }
    let payload = &packet[header_len..];
    let mut fragments = Vec::with_capacity(payload.len().div_ceil(max_payload));
    let mut offset = 0usize;
    while offset < payload.len() {
        let remaining = payload.len() - offset;
        let length = remaining.min(max_payload);
        let more = length < remaining;
        let mut fragment = udp_packet_pool().acquire();
        fragment.resize(header_len + length);
        {
            let fragment = fragment.as_mut_slice();
            fragment[..header_len].copy_from_slice(&packet[..header_len]);
            fragment[2..4].copy_from_slice(&((header_len + length) as u16).to_be_bytes());
            let mut flags_offset = ((offset / 8) as u16) & 0x1fff;
            if more {
                flags_offset |= 0x2000;
            }
            fragment[6..8].copy_from_slice(&flags_offset.to_be_bytes());
            fragment[10..12].fill(0);
            let checksum = checksum(&fragment[..header_len]);
            fragment[10..12].copy_from_slice(&checksum.to_be_bytes());
            fragment[header_len..].copy_from_slice(&payload[offset..offset + length]);
        }
        fragments.push(fragment.into_bytes());
        offset += length;
    }
    Ok(fragments)
}

fn fragment_ipv6(packet: &[u8], max_packet: usize) -> Result<Vec<Bytes>> {
    if packet.len() < 48 || packet[0] >> 4 != 6 {
        return Err("cannot fragment a non-IPv6 packet".into());
    }
    if max_packet <= 48 {
        return Err("IPv6 packet cannot be fragmented within the tunnel MTU".into());
    }
    let max_payload = (max_packet - 48) & !7;
    if max_payload == 0 {
        return Err("IPv6 fragment payload would be empty".into());
    }
    let payload = &packet[40..];
    let mut identification = [0u8; 4];
    getrandom::fill(&mut identification).map_err(|err| err.to_string())?;
    let next_header = packet[6];
    let mut fragments = Vec::with_capacity(payload.len().div_ceil(max_payload));
    let mut offset = 0usize;
    while offset < payload.len() {
        let remaining = payload.len() - offset;
        let length = remaining.min(max_payload);
        let more = length < remaining;
        let mut fragment = udp_packet_pool().acquire();
        fragment.resize(48 + length);
        {
            let fragment = fragment.as_mut_slice();
            fragment[..40].copy_from_slice(&packet[..40]);
            fragment[4..6].copy_from_slice(&((8 + length) as u16).to_be_bytes());
            fragment[6] = 44;
            fragment[40] = next_header;
            let flags_offset = (((offset / 8) as u16) << 3) | u16::from(more);
            fragment[42..44].copy_from_slice(&flags_offset.to_be_bytes());
            fragment[44..48].copy_from_slice(&identification);
            fragment[48..].copy_from_slice(&payload[offset..offset + length]);
        }
        fragments.push(fragment.into_bytes());
        offset += length;
    }
    Ok(fragments)
}

pub fn parse_udp(packet: &[u8]) -> Option<(SocketAddr, Vec<u8>)> {
    parse_udp_detailed(packet).map(|(remote, _, payload)| (remote, payload))
}

pub fn parse_udp_detailed(packet: &[u8]) -> Option<(SocketAddr, u16, Vec<u8>)> {
    match packet.first()? >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = ((packet[0] & 0x0f) as usize) * 4;
            if ihl < 20 || packet.len() < ihl + 8 || packet[9] != 17 {
                return None;
            }
            let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if total < ihl + 8 {
                return None;
            }
            let end = total.min(packet.len());
            let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            let _ = dst;
            parse_udp_header(src.into(), &packet[ihl..end])
        }
        6 => {
            if packet.len() < 40 || packet[6] != 17 {
                return None;
            }
            let length = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            let end = (40 + length).min(packet.len());
            let mut src = [0u8; 16];
            src.copy_from_slice(&packet[8..24]);
            parse_udp_header(Ipv6Addr::from(src).into(), &packet[40..end])
        }
        _ => None,
    }
}

pub fn parse_udp_detailed_bytes(packet: &Bytes) -> Option<(SocketAddr, u16, Bytes)> {
    match packet.first()? >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = ((packet[0] & 0x0f) as usize) * 4;
            if ihl < 20 || packet.len() < ihl + 8 || packet[9] != 17 {
                return None;
            }
            let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if total < ihl + 8 {
                return None;
            }
            let end = total.min(packet.len());
            let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            parse_udp_header_bytes(src.into(), packet.slice(ihl..end))
        }
        6 => {
            if packet.len() < 40 || packet[6] != 17 {
                return None;
            }
            let length = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            let end = (40 + length).min(packet.len());
            let mut src = [0u8; 16];
            src.copy_from_slice(&packet[8..24]);
            parse_udp_header_bytes(Ipv6Addr::from(src).into(), packet.slice(40..end))
        }
        _ => None,
    }
}

fn parse_udp_header(src: IpAddr, udp: &[u8]) -> Option<(SocketAddr, u16, Vec<u8>)> {
    if udp.len() < 8 {
        return None;
    }
    let source_port = u16::from_be_bytes([udp[0], udp[1]]);
    let destination_port = u16::from_be_bytes([udp[2], udp[3]]);
    let length = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if length < 8 || length > udp.len() {
        return None;
    }
    Some((
        SocketAddr::new(src, source_port),
        destination_port,
        udp[8..length].to_vec(),
    ))
}

fn parse_udp_header_bytes(src: IpAddr, udp: Bytes) -> Option<(SocketAddr, u16, Bytes)> {
    if udp.len() < 8 {
        return None;
    }
    let source_port = u16::from_be_bytes([udp[0], udp[1]]);
    let destination_port = u16::from_be_bytes([udp[2], udp[3]]);
    let length = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if length < 8 || length > udp.len() {
        return None;
    }
    Some((
        SocketAddr::new(src, source_port),
        destination_port,
        udp.slice(8..length),
    ))
}

pub fn build_ipv4_udp(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Bytes {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut packet = udp_packet_pool().acquire();
    packet.resize(total_len);
    fill_ipv4_udp(packet.as_mut_slice(), src, dst, src_port, dst_port, payload);
    packet.into_bytes()
}

fn fill_ipv4_udp(
    packet: &mut [u8],
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    let header_checksum = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&header_checksum.to_be_bytes());
    packet[20..22].copy_from_slice(&src_port.to_be_bytes());
    packet[22..24].copy_from_slice(&dst_port.to_be_bytes());
    packet[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    packet[28..].copy_from_slice(payload);
    let udp_len = (udp_len as u16).to_be_bytes();
    let udp_checksum = checksum_parts(&[
        &src.octets(),
        &dst.octets(),
        &[0, 17],
        &udp_len,
        &packet[20..],
    ]);
    let udp_checksum = if udp_checksum == 0 {
        0xffff
    } else {
        udp_checksum
    };
    packet[26..28].copy_from_slice(&udp_checksum.to_be_bytes());
}

pub fn build_ipv6_udp(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Bytes {
    let udp_len = 8 + payload.len();
    let mut packet = udp_packet_pool().acquire();
    packet.resize(40 + udp_len);
    fill_ipv6_udp(packet.as_mut_slice(), src, dst, src_port, dst_port, payload);
    packet.into_bytes()
}

fn fill_ipv6_udp(
    packet: &mut [u8],
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) {
    let udp_len = 8 + payload.len();
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    packet[6] = 17;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&src.octets());
    packet[24..40].copy_from_slice(&dst.octets());
    packet[40..42].copy_from_slice(&src_port.to_be_bytes());
    packet[42..44].copy_from_slice(&dst_port.to_be_bytes());
    packet[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
    packet[48..].copy_from_slice(payload);
    let udp_len = (udp_len as u32).to_be_bytes();
    let udp_checksum = checksum_parts(&[
        &src.octets(),
        &dst.octets(),
        &udp_len,
        &[0, 0, 0, 17],
        &packet[40..],
    ]);
    let udp_checksum = if udp_checksum == 0 {
        0xffff
    } else {
        udp_checksum
    };
    packet[46..48].copy_from_slice(&udp_checksum.to_be_bytes());
}

pub(crate) fn checksum(data: &[u8]) -> u16 {
    checksum_parts(&[data])
}

pub(crate) fn checksum_parts(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    let mut pending_high = None;
    for part in parts {
        let mut bytes = *part;
        if let Some(high) = pending_high.take() {
            if let Some((&first, rest)) = bytes.split_first() {
                sum += u16::from_be_bytes([high, first]) as u32;
                bytes = rest;
            } else {
                pending_high = Some(high);
                continue;
            }
        }
        let (chunks, remainder) = bytes.as_chunks::<2>();
        for chunk in chunks {
            sum += u16::from_be_bytes(*chunk) as u32;
        }
        if let Some(&byte) = remainder.first() {
            pending_high = Some(byte);
        }
    }
    if let Some(high) = pending_high {
        sum += (high as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !sum as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_udp_roundtrip_and_checksums() {
        let src = Ipv4Addr::new(172, 16, 0, 2);
        let dst = Ipv4Addr::new(10, 0, 0, 9);
        let packet = build_ipv4_udp(src, dst, 1234, 9999, b"ping");
        assert_eq!(checksum(&packet[..20]), 0);
        let (remote, payload) = parse_udp(&packet).unwrap();
        assert_eq!(remote, SocketAddr::new(src.into(), 1234));
        assert_eq!(payload, b"ping");
        let (remote, destination_port, payload) = parse_udp_detailed(&packet).unwrap();
        assert_eq!(remote, SocketAddr::new(src.into(), 1234));
        assert_eq!(destination_port, 9999);
        assert_eq!(payload, b"ping");
    }

    #[test]
    fn ipv6_udp_roundtrip() {
        let src: Ipv6Addr = "2606:4700::2".parse().unwrap();
        let dst: Ipv6Addr = "2606:4700::9".parse().unwrap();
        let packet = build_ipv6_udp(src, dst, 5555, 53, b"dns!");
        let (remote, payload) = parse_udp(&packet).unwrap();
        assert_eq!(remote, SocketAddr::new(src.into(), 5555));
        assert_eq!(payload, b"dns!");
    }

    #[test]
    fn bytes_parser_keeps_the_udp_payload_as_a_slice() {
        let packet = build_ipv4_udp(
            Ipv4Addr::new(1, 2, 3, 4),
            Ipv4Addr::new(5, 6, 7, 8),
            1000,
            2000,
            b"payload",
        );
        let expected = packet[28..].as_ptr();
        let (_, _, payload) = parse_udp_detailed_bytes(&packet).unwrap();
        assert_eq!(&payload[..], b"payload");
        assert_eq!(payload.as_ptr(), expected);
    }

    #[test]
    fn udp_checksum_is_valid() {
        let src = Ipv4Addr::new(1, 2, 3, 4);
        let dst = Ipv4Addr::new(5, 6, 7, 8);
        let packet = build_ipv4_udp(src, dst, 1000, 2000, b"payload");
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.extend_from_slice(&[0, 17]);
        pseudo.extend_from_slice(&packet[24..26]);
        pseudo.extend_from_slice(&packet[20..]);
        assert_eq!(checksum(&pseudo), 0);
    }

    #[test]
    fn checksum_parts_matches_checksum_across_odd_boundaries() {
        let data = b"checksum across an odd number of parts";
        let expected = checksum(data);
        for split in 0..=data.len() {
            assert_eq!(checksum_parts(&[&data[..split], &data[split..]]), expected);
        }
    }

    #[test]
    fn rejects_truncated_ipv4_lengths() {
        let mut packet = build_ipv4_udp(
            Ipv4Addr::new(1, 2, 3, 4),
            Ipv4Addr::new(5, 6, 7, 8),
            1000,
            2000,
            b"payload",
        )
        .to_vec();
        packet[2..4].copy_from_slice(&8u16.to_be_bytes());
        assert!(parse_udp(&packet).is_none());
    }

    #[test]
    fn fragments_large_ipv4_udp_packets() {
        let packet = build_ipv4_udp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(10, 0, 0, 9),
            1234,
            9999,
            &vec![0x5a; 3000],
        );
        let fragments = fragment_ipv4(&packet, 600).unwrap();
        assert!(fragments.len() > 1);
        let mut payload = Vec::new();
        for (index, fragment) in fragments.iter().enumerate() {
            assert!(fragment.len() <= 600);
            assert_eq!(checksum(&fragment[..20]), 0);
            let flags_offset = u16::from_be_bytes([fragment[6], fragment[7]]);
            assert_eq!(usize::from(flags_offset & 0x1fff) * 8, payload.len());
            let more = flags_offset & 0x2000 != 0;
            assert_eq!(more, index + 1 < fragments.len());
            payload.extend_from_slice(&fragment[20..]);
        }
        assert_eq!(payload, packet[20..]);
    }

    #[test]
    fn reassembles_ipv4_udp_fragments() {
        let packet = build_ipv4_udp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(10, 0, 0, 9),
            1234,
            9999,
            &vec![0xa5; 3000],
        );
        let fragments = Mutex::new(HashMap::new());
        let mut rebuilt = None;
        for fragment in fragment_ipv4(&packet, 600).unwrap() {
            if let Some(packet) = reassemble_ipv4(fragment, &fragments) {
                rebuilt = Some(packet);
            }
        }
        let rebuilt = rebuilt.unwrap();
        assert_eq!(checksum(&rebuilt[..20]), 0);
        assert_eq!(rebuilt[20..], packet[20..]);
        let (remote, payload) = parse_udp(&rebuilt).unwrap();
        assert_eq!(remote, SocketAddr::from(([172, 16, 0, 2], 1234)));
        assert_eq!(payload.len(), 3000);
    }

    #[test]
    fn reassembly_copies_small_fragments_out_of_large_datagrams() {
        let packet = build_ipv4_udp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(10, 0, 0, 9),
            1234,
            9999,
            &vec![0xa5; 3000],
        );
        let mut fragments = fragment_ipv4(&packet, 600).unwrap();
        let fragment = fragments.remove(0);
        let mut backing = vec![0u8; 64 * 1024];
        backing[..fragment.len()].copy_from_slice(&fragment);
        let backing = Bytes::from(backing);
        let start = backing.as_ptr() as usize;
        let end = start + backing.len();
        let reassembly = Mutex::new(HashMap::new());
        assert!(reassemble_ipv4(backing, &reassembly).is_none());
        let reassembly = reassembly.lock().unwrap();
        let set = reassembly.values().next().unwrap();
        assert!(!(start..end).contains(&(set.header.as_ptr() as usize)));
        assert!(set
            .parts
            .values()
            .all(|part| !(start..end).contains(&(part.as_ptr() as usize))));
    }

    #[test]
    fn ipv4_reassembly_tracks_have_bytes_incrementally() {
        let packet = build_ipv4_udp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(10, 0, 0, 9),
            1234,
            9999,
            &vec![0x5a; 3000],
        );
        let mut fragments = fragment_ipv4(&packet, 600).unwrap();
        let first = fragments.remove(0);
        let expected = first.len() - 20;
        let reassembly = Mutex::new(HashMap::new());
        assert!(reassemble_ipv4(first, &reassembly).is_none());
        let reassembly = reassembly.lock().unwrap();
        assert_eq!(reassembly.values().next().unwrap().have_bytes, expected);
    }

    #[test]
    fn ipv6_reassembly_copies_small_fragments_out_of_large_datagrams() {
        let src: Ipv6Addr = "2606:4700::2".parse().unwrap();
        let dst: Ipv6Addr = "2606:4700::9".parse().unwrap();
        let packet = build_ipv6_udp(src, dst, 5555, 9999, &vec![0x6b; 3000]);
        let mut fragments = fragment_ipv6(&packet, 600).unwrap();
        let fragment = fragments.remove(0);
        let mut backing = vec![0u8; 64 * 1024];
        backing[..fragment.len()].copy_from_slice(&fragment);
        let backing = Bytes::from(backing);
        let start = backing.as_ptr() as usize;
        let end = start + backing.len();
        let reassembly = Mutex::new(HashMap::new());
        assert!(reassemble_ipv6(backing, &reassembly).is_none());
        let reassembly = reassembly.lock().unwrap();
        let set = reassembly.values().next().unwrap();
        assert!(!(start..end).contains(&(set.base.as_ptr() as usize)));
        assert!(set
            .parts
            .values()
            .all(|part| !(start..end).contains(&(part.as_ptr() as usize))));
    }

    #[test]
    fn ipv6_reassembly_tracks_have_bytes_incrementally() {
        let src: Ipv6Addr = "2606:4700::2".parse().unwrap();
        let dst: Ipv6Addr = "2606:4700::9".parse().unwrap();
        let packet = build_ipv6_udp(src, dst, 5555, 9999, &vec![0x4c; 3000]);
        let mut fragments = fragment_ipv6(&packet, 600).unwrap();
        let first = fragments.remove(0);
        let expected = first.len() - 48;
        let reassembly = Mutex::new(HashMap::new());
        assert!(reassemble_ipv6(first, &reassembly).is_none());
        let reassembly = reassembly.lock().unwrap();
        assert_eq!(reassembly.values().next().unwrap().have_bytes, expected);
    }

    #[test]
    fn fragments_and_reassembles_large_ipv6_udp_packets() {
        let src: Ipv6Addr = "2606:4700::2".parse().unwrap();
        let dst: Ipv6Addr = "2606:4700::9".parse().unwrap();
        let packet = build_ipv6_udp(src, dst, 5555, 9999, &vec![0x6b; 3000]);
        let fragments = fragment_ipv6(&packet, 600).unwrap();
        assert!(fragments.len() > 1);
        let reassembly = Mutex::new(HashMap::new());
        let mut rebuilt = None;
        for fragment in fragments {
            assert_eq!(fragment[6], 44);
            if let Some(packet) = reassemble_ipv6(fragment, &reassembly) {
                rebuilt = Some(packet);
            }
        }
        let rebuilt = rebuilt.unwrap();
        assert_eq!(rebuilt, packet);
        let (remote, payload) = parse_udp(&rebuilt).unwrap();
        assert_eq!(remote, SocketAddr::new(src.into(), 5555));
        assert_eq!(payload.len(), 3000);
    }
}
