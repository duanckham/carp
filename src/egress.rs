use crate::Result;
use rustls::pki_types::ServerName;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const MAX_PROXY_RESPONSE_HEADER: usize = 64 * 1024;

pub trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncIo for T {}

pub type BoxIo = Box<dyn AsyncIo>;

pub async fn connect_tls(
    connect_host: &str,
    port: u16,
    tls: Arc<rustls::ClientConfig>,
    server_name: &str,
) -> Result<tokio_rustls::client::TlsStream<BoxIo>> {
    let proxy_host = if server_name.is_empty() {
        connect_host
    } else {
        server_name
    };
    let stream: BoxIo = match proxy_for(proxy_host, port) {
        Some(proxy) => connect_through_proxy(&proxy, proxy_host, port).await?,
        None => {
            let tcp = TcpStream::connect((connect_host, port)).await?;
            tcp.set_nodelay(true)?;
            Box::new(tcp)
        }
    };
    let name = ServerName::try_from(server_name.to_string())?;
    Ok(TlsConnector::from(tls).connect(name, stream).await?)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Proxy {
    scheme: String,
    host: String,
    port: u16,
    authorization: Option<String>,
}

fn proxy_for(host: &str, port: u16) -> Option<Proxy> {
    if host.eq_ignore_ascii_case("localhost") {
        return None;
    }
    if host
        .parse::<IpAddr>()
        .is_ok_and(|address| address.is_loopback())
    {
        return None;
    }
    if bypass_proxy(host, port, &no_proxy()) {
        return None;
    }
    let raw = std::env::var("HTTPS_PROXY")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            std::env::var("https_proxy")
                .ok()
                .filter(|value| !value.trim().is_empty())
        })?;
    parse_proxy_url(&raw)
}

fn no_proxy() -> String {
    std::env::var("NO_PROXY")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            std::env::var("no_proxy")
                .ok()
                .filter(|value| !value.trim().is_empty())
        })
        .unwrap_or_default()
}

fn parse_proxy_url(raw: &str) -> Option<Proxy> {
    let raw = raw.trim();
    let (scheme, rest) = match raw.split_once("://") {
        Some((scheme, rest)) => (scheme, rest),
        None => ("http", raw),
    };
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?.trim();
    if authority.is_empty() {
        return None;
    }
    let (userinfo, authority) = match authority.rsplit_once('@') {
        Some((userinfo, authority)) => (Some(userinfo), authority),
        None => (None, authority),
    };
    let (host, port) = split_authority(authority, if scheme == "https" { 443 } else { 80 })?;
    let authorization = userinfo.map(|userinfo| {
        let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
        let user = percent_decode(user);
        let password = percent_decode(password);
        format!(
            "Basic {}",
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                format!("{user}:{password}")
            )
        )
    });
    Some(Proxy {
        scheme,
        host,
        port,
        authorization,
    })
}

fn split_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = rest[..end].to_string();
        host.parse::<std::net::Ipv6Addr>().ok()?;
        let port = match rest[end + 1..].strip_prefix(':') {
            Some(port) => port.parse::<u16>().ok()?,
            None if rest[end + 1..].is_empty() => default_port,
            None => return None,
        };
        return Some((host, port));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => (host, port.parse::<u16>().ok()?),
        Some(_) => return None,
        None => (authority, default_port),
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let high = hex_value(bytes[index + 1]);
            let low = hex_value(bytes[index + 2]);
            if let (Some(high), Some(low)) = (high, low) {
                out.push((high << 4) | low);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn bypass_proxy(host: &str, port: u16, no_proxy: &str) -> bool {
    let host_ip = host.parse::<IpAddr>().ok();
    for entry in no_proxy.split(',').map(str::trim) {
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        if let Some((network, prefix)) = entry.split_once('/') {
            if let (Some(address), Ok(prefix)) = (host_ip, prefix.parse::<u8>()) {
                if ip_in_network(address, network, prefix) {
                    return true;
                }
            }
            continue;
        }
        let (entry_host, entry_port) = match entry.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host, port.parse::<u16>().ok()),
            _ => (entry, None),
        };
        if entry_port.is_some_and(|entry_port| entry_port != port) {
            continue;
        }
        let entry_host = entry_host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_start_matches("*.")
            .trim_start_matches('.');
        if entry_host.is_empty() {
            continue;
        }
        if host.eq_ignore_ascii_case(entry_host)
            || host
                .to_ascii_lowercase()
                .ends_with(&format!(".{}", entry_host.to_ascii_lowercase()))
        {
            return true;
        }
    }
    false
}

fn ip_in_network(address: IpAddr, network: &str, prefix: u8) -> bool {
    match (address, network.trim().parse::<IpAddr>().ok()) {
        (IpAddr::V4(address), Some(IpAddr::V4(network))) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            u32::from(address) & mask == u32::from(network) & mask
        }
        (IpAddr::V6(address), Some(IpAddr::V6(network))) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            u128::from(address) & mask == u128::from(network) & mask
        }
        _ => false,
    }
}

async fn connect_through_proxy(proxy: &Proxy, host: &str, port: u16) -> Result<BoxIo> {
    let mut stream: BoxIo = if proxy.scheme == "https" {
        let tcp = TcpStream::connect((proxy.host.as_str(), proxy.port)).await?;
        tcp.set_nodelay(true)?;
        let tls = proxy_tls_config()?;
        let name = ServerName::try_from(proxy.host.clone())?;
        Box::new(TlsConnector::from(tls).connect(name, tcp).await?)
    } else {
        let tcp = TcpStream::connect((proxy.host.as_str(), proxy.port)).await?;
        tcp.set_nodelay(true)?;
        Box::new(tcp)
    };

    let authority = authority(host, port);
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(authorization) = &proxy.authorization {
        request.push_str("Proxy-Authorization: ");
        request.push_str(authorization);
        request.push_str("\r\n");
    }
    request.push_str("Proxy-Connection: Keep-Alive\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    let status = read_proxy_status(&mut stream).await?;
    if status != 200 {
        return Err(format!("proxy CONNECT rejected with HTTP status {status}").into());
    }
    Ok(stream)
}

fn proxy_tls_config() -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(tls))
}

async fn read_proxy_status<S>(stream: &mut S) -> Result<u16>
where
    S: AsyncRead + Unpin,
{
    let mut raw = Vec::new();
    let mut buffer = [0u8; 2048];
    loop {
        let n = stream.read(&mut buffer).await?;
        if n == 0 {
            return Err("proxy closed before returning a CONNECT response".into());
        }
        raw.extend_from_slice(&buffer[..n]);
        if raw.len() > MAX_PROXY_RESPONSE_HEADER {
            return Err("proxy CONNECT response headers are too large".into());
        }
        if let Some(end) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            raw.truncate(end);
            break;
        }
    }
    let head = std::str::from_utf8(&raw)?;
    let status_line = head.lines().next().ok_or("empty proxy response")?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .ok_or("malformed proxy status line")?
        .parse::<u16>()?;
    Ok(status)
}

fn authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proxy_urls() {
        let proxy = parse_proxy_url("http://proxy.example:8080").unwrap();
        assert_eq!(proxy.scheme, "http");
        assert_eq!(proxy.host, "proxy.example");
        assert_eq!(proxy.port, 8080);
        assert!(proxy.authorization.is_none());

        let proxy = parse_proxy_url("https://user:p%40ss@[2001:db8::1]:9443/path").unwrap();
        assert_eq!(proxy.scheme, "https");
        assert_eq!(proxy.host, "2001:db8::1");
        assert_eq!(proxy.port, 9443);
        assert_eq!(proxy.authorization.as_deref(), Some("Basic dXNlcjpwQHNz"));
    }

    #[test]
    fn accepts_proxy_urls_without_a_scheme() {
        let proxy = parse_proxy_url("proxy.example:3128").unwrap();
        assert_eq!(proxy.scheme, "http");
        assert_eq!(proxy.host, "proxy.example");
        assert_eq!(proxy.port, 3128);
    }

    #[test]
    fn rejects_unsupported_proxy_urls() {
        assert!(parse_proxy_url("socks5://127.0.0.1:1080").is_none());
        assert!(parse_proxy_url("http://").is_none());
        assert!(parse_proxy_url("http://[::1").is_none());
    }

    #[test]
    fn matches_no_proxy_entries() {
        assert!(bypass_proxy("example.com", 443, "example.com"));
        assert!(bypass_proxy("api.example.com", 443, ".example.com"));
        assert!(bypass_proxy("api.example.com", 443, "example.com"));
        assert!(bypass_proxy("example.com", 443, "*"));
        assert!(bypass_proxy("10.1.2.3", 443, "10.0.0.0/8"));
        assert!(bypass_proxy("example.com", 443, "example.com:443"));
        assert!(!bypass_proxy("example.com", 80, "example.com:443"));
        assert!(!bypass_proxy("example.net", 443, "example.com"));
        assert!(!bypass_proxy("badexample.com", 443, "example.com"));
    }

    #[tokio::test]
    async fn parses_proxy_connect_responses() {
        let (mut client, mut proxy) = tokio::io::duplex(1024);
        proxy
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(read_proxy_status(&mut client).await.unwrap(), 200);

        let (mut client, mut proxy) = tokio::io::duplex(1024);
        proxy
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(read_proxy_status(&mut client).await.unwrap(), 407);
    }
}
