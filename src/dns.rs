use crate::tcp::TunnelClient;
use crate::udp::UdpTunnel;
use crate::Result;
use rustls::pki_types::ServerName;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio_rustls::TlsConnector;

pub struct LocalDns {
    servers: Vec<SocketAddr>,
    timeout: Duration,
}

impl LocalDns {
    pub fn new(servers: Vec<SocketAddr>, timeout: Duration) -> Self {
        Self { servers, timeout }
    }

    pub async fn resolve(&self, name: &str) -> Result<Vec<IpAddr>> {
        let mut last_error = String::from("no DNS servers configured");
        for server in &self.servers {
            for query_type in [1u16, 28u16] {
                let id = random_id();
                let query = build_query(name, query_type, id);
                let bind = if server.is_ipv4() {
                    SocketAddr::from(([0, 0, 0, 0], 0))
                } else {
                    SocketAddr::from(([0u16; 8], 0))
                };
                let attempt = async {
                    let socket = UdpSocket::bind(bind).await?;
                    socket.connect(server).await?;
                    socket.send(&query).await?;
                    let mut response = vec![0u8; 4096];
                    let len = socket.recv(&mut response).await?;
                    response.truncate(len);
                    Ok::<_, std::io::Error>(parse_response_checked(&response, id))
                };
                match tokio::time::timeout(self.timeout, attempt).await {
                    Ok(Ok(addresses)) if !addresses.is_empty() => return Ok(addresses),
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => last_error = err.to_string(),
                    Err(_) => last_error = format!("DNS query to {server} timed out"),
                }
            }
        }
        Err(format!("DNS resolution failed for {name}: {last_error}").into())
    }
}

pub struct InTunnelDns {
    client: Arc<TunnelClient>,
    servers: Vec<SocketAddr>,
    timeout: Duration,
    tls: Arc<rustls::ClientConfig>,
    force_tls: bool,
    udp: Option<Arc<UdpTunnel>>,
}

impl InTunnelDns {
    pub fn new(
        client: Arc<TunnelClient>,
        servers: Vec<SocketAddr>,
        timeout: Duration,
    ) -> Result<Self> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            client,
            servers,
            timeout,
            tls: Arc::new(tls),
            force_tls: false,
            udp: None,
        })
    }

    pub fn with_tls(
        client: Arc<TunnelClient>,
        servers: Vec<SocketAddr>,
        timeout: Duration,
        tls: Arc<rustls::ClientConfig>,
    ) -> Self {
        Self {
            client,
            servers,
            timeout,
            tls,
            force_tls: true,
            udp: None,
        }
    }

    pub fn with_udp(
        client: Arc<TunnelClient>,
        udp: Arc<UdpTunnel>,
        servers: Vec<SocketAddr>,
        timeout: Duration,
    ) -> Result<Self> {
        let mut resolver = Self::new(client, servers, timeout)?;
        resolver.udp = Some(udp);
        Ok(resolver)
    }

    pub async fn resolve(&self, name: &str) -> Result<Vec<IpAddr>> {
        let mut last_error = String::from("no DNS servers configured");
        for server in &self.servers {
            for query_type in [1u16, 28u16] {
                let id = random_id();
                let query = build_query(name, query_type, id);
                let request = async {
                    match &self.udp {
                        Some(udp) if server.port() == 53 => {
                            query_udp_server(udp, *server, &query).await
                        }
                        _ => {
                            query_server(&self.client, &self.tls, self.force_tls, *server, &query)
                                .await
                        }
                    }
                };
                let attempt = tokio::time::timeout(self.timeout, request).await;
                match attempt {
                    Ok(Ok(addresses)) if !addresses.is_empty() => return Ok(addresses),
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => last_error = err.to_string(),
                    Err(_) => last_error = format!("DNS query to {server} timed out"),
                }
            }
        }
        Err(format!("DNS resolution failed for {name}: {last_error}").into())
    }
}

async fn query_udp_server(
    tunnel: &UdpTunnel,
    server: SocketAddr,
    query: &[u8],
) -> Result<Vec<IpAddr>> {
    let (subscription, mut receiver) = tunnel
        .subscribe(server)
        .ok_or("cannot allocate an in-tunnel DNS flow")?;
    let result = async {
        tunnel.send(subscription, query)?;
        let response = receiver.recv().await.ok_or("in-tunnel DNS flow closed")?;
        Ok(parse_response_checked(&response, query_id(query)))
    }
    .await;
    tunnel.unsubscribe(subscription);
    result
}

async fn query_server(
    client: &TunnelClient,
    tls: &Arc<rustls::ClientConfig>,
    force_tls: bool,
    server: SocketAddr,
    query: &[u8],
) -> Result<Vec<IpAddr>> {
    let target = match server {
        SocketAddr::V4(addr) => format!("{}:{}", addr.ip(), addr.port()),
        SocketAddr::V6(addr) => format!("[{}]:{}", addr.ip(), addr.port()),
    };
    let mut stream = client.dial(&target).await?;

    if force_tls || server.port() == 853 {
        let server_name = ServerName::IpAddress(server.ip().into());
        let mut tls_stream = TlsConnector::from(tls.clone())
            .connect(server_name, stream)
            .await?;
        return exchange(&mut tls_stream, query).await;
    }
    exchange(&mut stream, query).await
}

async fn exchange<S>(stream: &mut S, query: &[u8]) -> Result<Vec<IpAddr>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(query);
    stream.write_all(&framed).await?;
    stream.flush().await?;
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await?;
    let mut response = vec![0u8; u16::from_be_bytes(len) as usize];
    stream.read_exact(&mut response).await?;
    Ok(parse_response_checked(&response, query_id(query)))
}

pub fn build_query(name: &str, query_type: u16, id: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&query_type.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

pub fn parse_response(response: &[u8]) -> Vec<IpAddr> {
    if response.len() < 12 {
        return Vec::new();
    }
    let questions = u16::from_be_bytes([response[4], response[5]]) as usize;
    let answers = u16::from_be_bytes([response[6], response[7]]) as usize;
    let mut offset = 12usize;
    for _ in 0..questions {
        offset = match skip_name(response, offset) {
            Some(offset) => offset + 4,
            None => return Vec::new(),
        };
    }
    let mut addresses = Vec::new();
    for _ in 0..answers {
        offset = match skip_name(response, offset) {
            Some(offset) => offset,
            None => return addresses,
        };
        if offset + 10 > response.len() {
            return addresses;
        }
        let kind = u16::from_be_bytes([response[offset], response[offset + 1]]);
        let length = u16::from_be_bytes([response[offset + 8], response[offset + 9]]) as usize;
        offset += 10;
        if offset + length > response.len() {
            return addresses;
        }
        match kind {
            1 if length == 4 => {
                addresses.push(IpAddr::V4(Ipv4Addr::new(
                    response[offset],
                    response[offset + 1],
                    response[offset + 2],
                    response[offset + 3],
                )));
            }
            28 if length == 16 => {
                let mut raw = [0u8; 16];
                raw.copy_from_slice(&response[offset..offset + 16]);
                addresses.push(IpAddr::V6(Ipv6Addr::from(raw)));
            }
            _ => {}
        }
        offset += length;
    }
    addresses
}

fn query_id(query: &[u8]) -> u16 {
    query
        .get(..2)
        .map(|id| u16::from_be_bytes([id[0], id[1]]))
        .unwrap_or(0)
}

fn parse_response_checked(response: &[u8], expected_id: u16) -> Vec<IpAddr> {
    if response.len() < 12
        || response[..2] != expected_id.to_be_bytes()
        || response[2] & 0x80 == 0
        || response[3] & 0x0f != 0
    {
        return Vec::new();
    }
    parse_response(response)
}

fn skip_name(buf: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        let len = *buf.get(offset)? as usize;
        if len == 0 {
            return Some(offset + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Some(offset + 2);
        }
        offset += 1 + len;
    }
}

fn random_id() -> u16 {
    let mut raw = [0u8; 2];
    let _ = getrandom::fill(&mut raw);
    u16::from_be_bytes(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::masque::{DatagramTransport, TestTransport};
    use crate::udp::{build_ipv4_udp, parse_udp_detailed};

    #[test]
    fn builds_a_query() {
        let query = build_query("example.com", 1, 0x1234);
        assert_eq!(&query[..2], &[0x12, 0x34]);
        assert_eq!(&query[12..14], &[7, b'e']);
        assert_eq!(&query[query.len() - 4..], &[0, 1, 0, 1]);
    }

    #[test]
    fn parses_an_answer() {
        let mut response = vec![0u8; 12];
        response[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
        response[2] = 0x80;
        response[4..6].copy_from_slice(&1u16.to_be_bytes());
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e']);
        response.extend_from_slice(&[3, b'c', b'o', b'm', 0]);
        response.extend_from_slice(&[0, 1, 0, 1]);
        response.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        assert_eq!(
            parse_response_checked(&response, 0x1234),
            vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]
        );
        assert!(parse_response_checked(&response, 0x4321).is_empty());
        response[2] = 0;
        assert!(parse_response_checked(&response, 0x1234).is_empty());
        response[2] = 0x80;
        response[3] = 2;
        assert!(parse_response_checked(&response, 0x1234).is_empty());
    }

    #[tokio::test]
    async fn port_53_queries_use_the_ip_tunnel() {
        let transport = TestTransport::new(1200);
        let udp = Arc::new(UdpTunnel::with_transport_link(
            Arc::new(DatagramTransport::Test(transport.clone())),
            "100.96.0.3",
            "",
            None,
            Some(Duration::from_secs(60)),
        ));
        tokio::spawn(udp.clone().run());

        let server: SocketAddr = "9.9.9.9:53".parse().unwrap();
        let query = build_query("example.com", 1, 0x4242);
        let resolver = {
            let udp = udp.clone();
            let query = query.clone();
            tokio::spawn(async move { query_udp_server(&udp, server, &query).await })
        };

        let packet = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if let Some(packet) = transport.take_sent().into_iter().next() {
                    return packet;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let (local, remote_port, payload) = parse_udp_detailed(&packet).unwrap();
        assert_eq!(local, "100.96.0.3:40000".parse().unwrap());
        assert_eq!(remote_port, 53);
        assert_eq!(payload, query);

        let mut response = vec![0u8; 12];
        response[0..2].copy_from_slice(&query[0..2]);
        response[2] = 0x80;
        response[4..6].copy_from_slice(&1u16.to_be_bytes());
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e']);
        response.extend_from_slice(&[3, b'c', b'o', b'm', 0]);
        response.extend_from_slice(&[0, 1, 0, 1]);
        response.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 5, 6, 7, 8]);
        let answer = build_ipv4_udp(
            "9.9.9.9".parse().unwrap(),
            "100.96.0.3".parse().unwrap(),
            53,
            local.port(),
            &response,
        );
        transport.inject(answer);

        let addresses = tokio::time::timeout(Duration::from_secs(1), resolver)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(addresses, vec![IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8))]);
    }
}
