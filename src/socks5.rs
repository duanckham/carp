use crate::dns::{InTunnelDns, LocalDns};
use crate::masque::relay_stream;
use crate::tcp::TunnelClient;
use crate::udp::UdpTunnel;
use crate::{log_info, log_warn, Result};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

pub struct SocksOptions {
    pub bind: SocketAddr,
    pub username: String,
    pub password: String,
    pub resolve_locally: bool,
    pub dns: Option<Arc<InTunnelDns>>,
    pub local_dns: Option<Arc<LocalDns>>,
    pub system_dns: bool,
    pub udp: Option<Arc<UdpTunnel>>,
}

pub async fn serve(proxy: Arc<TunnelClient>, options: SocksOptions) -> Result<()> {
    let listener = TcpListener::bind(options.bind).await?;
    log_info!("SOCKS proxy listening on {}", options.bind);
    serve_on(listener, proxy, options).await
}

pub async fn serve_on(
    listener: TcpListener,
    proxy: Arc<TunnelClient>,
    options: SocksOptions,
) -> Result<()> {
    let options = Arc::new(options);
    loop {
        let (stream, peer) = listener.accept().await?;
        let proxy = proxy.clone();
        let options = options.clone();
        tokio::spawn(async move {
            if let Err(err) = handle(proxy, stream, &options).await {
                log_warn!("socks5 client {peer}: {err}");
            }
        });
    }
}

async fn handle(
    proxy: Arc<TunnelClient>,
    mut stream: TcpStream,
    options: &SocksOptions,
) -> Result<()> {
    stream.set_nodelay(true)?;
    let version = read_u8(&mut stream).await?;
    if version != 5 {
        return Err("unsupported SOCKS version".into());
    }
    let count = read_u8(&mut stream).await? as usize;
    let mut methods = vec![0u8; count];
    stream.read_exact(&mut methods).await?;

    let require_auth = !options.username.is_empty() && !options.password.is_empty();
    let method = if require_auth {
        if !methods.contains(&2) {
            stream.write_all(&[5, 0xff]).await?;
            return Err("client does not offer username/password auth".into());
        }
        2
    } else if methods.contains(&0) {
        0
    } else {
        stream.write_all(&[5, 0xff]).await?;
        return Err("client does not offer no-auth".into());
    };
    stream.write_all(&[5, method]).await?;
    if method == 2 {
        authenticate(&mut stream, options).await?;
    }

    let header = [
        read_u8(&mut stream).await?,
        read_u8(&mut stream).await?,
        read_u8(&mut stream).await?,
    ];
    if header[0] != 5 {
        return Err("malformed SOCKS request".into());
    }
    let command = header[1];
    let address_type = read_u8(&mut stream).await?;
    let host = match address_type {
        1 => {
            let mut raw = [0u8; 4];
            stream.read_exact(&mut raw).await?;
            std::net::Ipv4Addr::from(raw).to_string()
        }
        3 => {
            let len = read_u8(&mut stream).await? as usize;
            let mut raw = vec![0u8; len];
            stream.read_exact(&mut raw).await?;
            String::from_utf8(raw)?
        }
        4 => {
            let mut raw = [0u8; 16];
            stream.read_exact(&mut raw).await?;
            std::net::Ipv6Addr::from(raw).to_string()
        }
        _ => {
            reply(&mut stream, 8, SocketAddr::from(([0, 0, 0, 0], 0))).await?;
            return Err("unsupported address type".into());
        }
    };
    let port = stream.read_u16().await?;

    if command == 3 {
        let Some(udp) = &options.udp else {
            reply(&mut stream, 7, SocketAddr::from(([0, 0, 0, 0], 0))).await?;
            return Err("UDP ASSOCIATE is not enabled in this mode".into());
        };
        let peer = stream.peer_addr()?;
        let local_ip = stream.local_addr()?.ip();
        let socket = Arc::new(UdpSocket::bind(SocketAddr::new(local_ip, 0)).await?);
        reply(&mut stream, 0, socket.local_addr()?).await?;
        return handle_udp(udp.clone(), socket, &mut stream, options, peer).await;
    }
    if command != 1 {
        reply(&mut stream, 7, SocketAddr::from(([0, 0, 0, 0], 0))).await?;
        return Err("only CONNECT is supported".into());
    }
    let target = match resolve_host(&host, port, options).await {
        Ok(target) => target,
        Err(err) => {
            reply(&mut stream, 4, SocketAddr::from(([0, 0, 0, 0], 0))).await?;
            return Err(err);
        }
    };
    let mut remote = match proxy.dial(&target).await {
        Ok(remote) => remote,
        Err(err) => {
            reply(&mut stream, 5, SocketAddr::from(([0, 0, 0, 0], 0))).await?;
            return Err(err);
        }
    };
    reply(&mut stream, 0, SocketAddr::from(([0, 0, 0, 0], 0))).await?;
    relay_stream(&mut stream, &mut remote).await
}

async fn handle_udp(
    tunnel: Arc<UdpTunnel>,
    socket: Arc<UdpSocket>,
    control: &mut TcpStream,
    options: &SocksOptions,
    control_peer: SocketAddr,
) -> Result<()> {
    let mut subscriptions = SubscriptionSet::new(tunnel.clone());
    let mut buf = vec![0u8; 65_536];
    let mut probe = [0u8; 1];
    loop {
        tokio::select! {
            closed = control.read(&mut probe) => {
                match closed {
                    Ok(0) | Err(_) => return Ok(()),
                    Ok(_) => {}
                }
            }
            received = socket.recv_from(&mut buf) => {
                let (n, client) = received?;
                if client.ip() != control_peer.ip() {
                    log_warn!("socks5 udp: ignoring datagram from {client}");
                    continue;
                }
                let Some((remote, payload)) = parse_udp_request(&buf[..n], options).await? else {
                    continue;
                };
                if !subscriptions.contains(&remote) {
                    let Some((subscription, mut receiver)) = tunnel.subscribe(remote) else {
                        log_warn!("socks5 udp: cannot allocate a flow for {remote}");
                        continue;
                    };
                    subscriptions.insert(remote, subscription);
                    let socket = socket.clone();
                    tokio::spawn(async move {
                        while let Some(payload) = receiver.recv().await {
                            let Some(packet) = build_udp_response(remote, &payload) else {
                                continue;
                            };
                            if socket.send_to(&packet, client).await.is_err() {
                                break;
                            }
                        }
                    });
                }
                let Some(subscription) = subscriptions.get(&remote) else {
                    continue;
                };
                if let Err(err) = tunnel.send(subscription, &payload) {
                    log_warn!("socks5 udp -> {remote}: {err}");
                    subscriptions.remove(&remote);
                }
            }
        }
    }
}

struct SubscriptionSet {
    tunnel: Arc<UdpTunnel>,
    entries: HashMap<SocketAddr, u64>,
}

impl SubscriptionSet {
    fn new(tunnel: Arc<UdpTunnel>) -> Self {
        Self {
            tunnel,
            entries: HashMap::new(),
        }
    }

    fn contains(&self, remote: &SocketAddr) -> bool {
        self.entries.contains_key(remote)
    }

    fn get(&self, remote: &SocketAddr) -> Option<u64> {
        self.entries.get(remote).copied()
    }

    fn insert(&mut self, remote: SocketAddr, subscription: u64) {
        self.entries.insert(remote, subscription);
    }

    fn remove(&mut self, remote: &SocketAddr) {
        if let Some(subscription) = self.entries.remove(remote) {
            self.tunnel.unsubscribe(subscription);
        }
    }
}

impl Drop for SubscriptionSet {
    fn drop(&mut self) {
        for (_, subscription) in self.entries.drain() {
            self.tunnel.unsubscribe(subscription);
        }
    }
}

async fn parse_udp_request(
    buf: &[u8],
    options: &SocksOptions,
) -> Result<Option<(SocketAddr, Vec<u8>)>> {
    if buf.len() < 4 || buf[0] != 0 || buf[1] != 0 {
        return Ok(None);
    }
    if buf[2] != 0 {
        return Ok(None);
    }
    let mut offset = 4;
    let host = match buf[3] {
        1 => {
            if buf.len() < offset + 4 {
                return Ok(None);
            }
            let ip = std::net::Ipv4Addr::new(
                buf[offset],
                buf[offset + 1],
                buf[offset + 2],
                buf[offset + 3],
            );
            offset += 4;
            ip.to_string()
        }
        4 => {
            if buf.len() < offset + 16 {
                return Ok(None);
            }
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&buf[offset..offset + 16]);
            offset += 16;
            std::net::Ipv6Addr::from(raw).to_string()
        }
        3 => {
            let len = *buf.get(offset).ok_or("truncated UDP request")? as usize;
            offset += 1;
            if buf.len() < offset + len {
                return Ok(None);
            }
            let host = String::from_utf8(buf[offset..offset + len].to_vec())?;
            offset += len;
            host
        }
        _ => return Ok(None),
    };
    if buf.len() < offset + 2 {
        return Ok(None);
    }
    let port = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
    offset += 2;
    let target = resolve_host(&host, port, options).await?;
    let remote: SocketAddr = target.parse()?;
    Ok(Some((remote, buf[offset..].to_vec())))
}

fn build_udp_response(remote: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![0, 0, 0];
    match remote {
        SocketAddr::V4(addr) => {
            out.push(1);
            out.extend_from_slice(&addr.ip().octets());
        }
        SocketAddr::V6(addr) => {
            out.push(4);
            out.extend_from_slice(&addr.ip().octets());
        }
    }
    out.extend_from_slice(&remote.port().to_be_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

async fn authenticate(stream: &mut TcpStream, options: &SocksOptions) -> Result<()> {
    let version = read_u8(stream).await?;
    if version != 1 {
        return Err("unsupported username/password auth version".into());
    }
    let user_len = read_u8(stream).await? as usize;
    let mut user = vec![0u8; user_len];
    stream.read_exact(&mut user).await?;
    let pass_len = read_u8(stream).await? as usize;
    let mut pass = vec![0u8; pass_len];
    stream.read_exact(&mut pass).await?;
    let ok = user == options.username.as_bytes() && pass == options.password.as_bytes();
    stream.write_all(&[1, ok as u8]).await?;
    if ok {
        Ok(())
    } else {
        Err("authentication failed".into())
    }
}

async fn reply(stream: &mut TcpStream, code: u8, addr: SocketAddr) -> Result<()> {
    let mut out = vec![5, code, 0];
    match addr {
        SocketAddr::V4(v4) => {
            out.push(1);
            out.extend_from_slice(&v4.ip().octets());
        }
        SocketAddr::V6(v6) => {
            out.push(4);
            out.extend_from_slice(&v6.ip().octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
    stream.write_all(&out).await?;
    Ok(())
}

async fn read_u8(stream: &mut TcpStream) -> Result<u8> {
    Ok(stream.read_u8().await?)
}

async fn resolve_host(host: &str, port: u16, options: &SocksOptions) -> Result<String> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(ip, port).to_string());
    }
    if !options.resolve_locally {
        if let Some(dns) = &options.dns {
            let mut addresses = dns.resolve(host).await?;
            addresses.sort_by_key(|ip| ip.is_ipv6());
            if let Some(ip) = addresses.first() {
                return Ok(SocketAddr::new(*ip, port).to_string());
            }
            return Err(format!("no in-tunnel address found for {host}").into());
        }
        return Ok(format!("{host}:{port}"));
    }
    if !options.system_dns {
        if let Some(dns) = &options.local_dns {
            let mut addresses = dns.resolve(host).await?;
            addresses.sort_by_key(|ip| ip.is_ipv6());
            if let Some(ip) = addresses.first() {
                return Ok(SocketAddr::new(*ip, port).to_string());
            }
        }
    }
    let mut addrs = tokio::net::lookup_host((host, port)).await?;
    addrs
        .next()
        .map(|addr| addr.to_string())
        .ok_or_else(|| format!("no address found for {host}").into())
}

pub async fn resolve_target(host: &str, port: u16, resolve_locally: bool) -> Result<String> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(ip, port).to_string());
    }
    if !resolve_locally {
        return Err("in-tunnel DNS is not available for this lookup".into());
    }
    let mut addrs = tokio::net::lookup_host((host, port)).await?;
    addrs
        .next()
        .map(|addr| addr.to_string())
        .ok_or_else(|| format!("no address found for {host}").into())
}
