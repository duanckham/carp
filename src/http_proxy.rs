use crate::dns::{InTunnelDns, LocalDns};
use crate::masque::relay_stream;
use crate::tcp::TunnelClient;
use crate::{log_info, log_warn, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MAX_BODY: usize = 64 * 1024 * 1024;

pub struct HttpProxyOptions {
    pub bind: SocketAddr,
    pub username: String,
    pub password: String,
    pub resolve_locally: bool,
    pub dns: Option<Arc<InTunnelDns>>,
    pub local_dns: Option<Arc<LocalDns>>,
    pub system_dns: bool,
}

struct Request {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

pub async fn serve(proxy: Arc<TunnelClient>, options: HttpProxyOptions) -> Result<()> {
    let listener = TcpListener::bind(options.bind).await?;
    log_info!("HTTP proxy listening on {}", options.bind);
    serve_on(listener, proxy, options).await
}

pub async fn serve_on(
    listener: TcpListener,
    proxy: Arc<TunnelClient>,
    options: HttpProxyOptions,
) -> Result<()> {
    let options = Arc::new(options);
    loop {
        let (stream, peer) = listener.accept().await?;
        let proxy = proxy.clone();
        let options = options.clone();
        tokio::spawn(async move {
            if let Err(err) = handle(proxy, stream, &options).await {
                log_warn!("http proxy client {peer}: {err}");
            }
        });
    }
}

async fn handle(
    proxy: Arc<TunnelClient>,
    mut client: TcpStream,
    options: &HttpProxyOptions,
) -> Result<()> {
    client.set_nodelay(true)?;
    let request = read_request(&mut client).await?;
    if !options.username.is_empty() && !options.password.is_empty() {
        let expected = format!(
            "Basic {}",
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                format!("{}:{}", options.username, options.password)
            )
        );
        let authorized = request.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("proxy-authorization") && *value == expected
        });
        if !authorized {
            client
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Proxy\"\r\nContent-Length: 0\r\n\r\n",
                )
                .await?;
            return Ok(());
        }
    }

    if request.method.eq_ignore_ascii_case("CONNECT") {
        let target = match authority_with_port(&request.target, 443) {
            Ok(target) => target,
            Err(err) => {
                client
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                    .await?;
                return Err(err);
            }
        };
        let target = match resolve_authority(&target, options).await {
            Ok(target) => target,
            Err(err) => {
                client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await?;
                return Err(err);
            }
        };
        let mut remote = match proxy.dial(&target).await {
            Ok(remote) => remote,
            Err(err) => {
                client
                    .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                    .await?;
                return Err(err);
            }
        };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        if !request.body.is_empty() {
            remote.write_all(&request.body).await?;
        }
        return relay_stream(&mut client, &mut remote).await;
    }

    forward(proxy.as_ref(), &mut client, request, options).await
}

async fn forward(
    proxy: &TunnelClient,
    client: &mut TcpStream,
    request: Request,
    options: &HttpProxyOptions,
) -> Result<()> {
    let (authority, path, scheme) = match split_absolute(&request.target, &request.headers) {
        Ok(parts) => parts,
        Err(err) => {
            client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Err(err);
        }
    };
    if scheme != "http" {
        client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Err("only plain HTTP requests can be forwarded; use CONNECT for TLS".into());
    }
    let target = authority_with_port(&authority, 80)?;
    let target = match resolve_authority(&target, options).await {
        Ok(target) => target,
        Err(err) => {
            client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Err(err);
        }
    };
    let mut remote = match proxy.dial(&target).await {
        Ok(remote) => remote,
        Err(err) => {
            client
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Err(err);
        }
    };

    let mut head = format!("{} {} {}\r\n", request.method, path, request.version);
    let mut has_host = false;
    for (name, value) in &request.headers {
        if name.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        if name.eq_ignore_ascii_case("proxy-authorization")
            || name.eq_ignore_ascii_case("proxy-connection")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("expect")
        {
            continue;
        }
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    if !has_host {
        head.push_str("Host: ");
        head.push_str(&authority);
        head.push_str("\r\n");
    }
    head.push_str("Connection: close\r\n\r\n");
    remote.write_all(head.as_bytes()).await?;
    if !request.body.is_empty() {
        remote.write_all(&request.body).await?;
    }

    let mut buffer = vec![0u8; 32 * 1024];
    loop {
        let n = remote.read(&mut buffer).await?;
        if n == 0 {
            break;
        }
        client.write_all(&buffer[..n]).await?;
    }
    let _ = remote.shutdown().await;
    Ok(())
}

async fn read_request(client: &mut TcpStream) -> Result<Request> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end;
    loop {
        let n = client.read(&mut buf).await?;
        if n == 0 {
            return Err("connection closed before request headers".into());
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.len() > 128 * 1024 {
            return Err("request headers too large".into());
        }
        if let Some(pos) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            header_end = pos;
            break;
        }
    }
    let head = std::str::from_utf8(&raw[..header_end])?;
    let mut lines = head.split("\r\n");
    let mut first = lines
        .next()
        .ok_or("missing request line")?
        .split_whitespace();
    let method = first.next().ok_or("missing method")?.to_string();
    let target = first.next().ok_or("missing request target")?.to_string();
    let version = first.next().unwrap_or("HTTP/1.1").to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    let is_connect = method.eq_ignore_ascii_case("CONNECT");
    if !is_connect
        && headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("expect") && value.eq_ignore_ascii_case("100-continue")
        })
    {
        client.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
    }
    let mut body = raw[header_end + 4..].to_vec();
    let chunked = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding")
            && value
                .split(',')
                .any(|coding| coding.trim().eq_ignore_ascii_case("chunked"))
    });
    if is_connect {
    } else if chunked {
        body = read_chunked_body(client, body, &mut buf).await?;
    } else {
        let content_length = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, value)| value.parse::<usize>().ok())
            .unwrap_or(0);
        if content_length > MAX_BODY {
            return Err("request body is too large".into());
        }
        while body.len() < content_length {
            let n = client.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&buf[..n]);
            if body.len() > MAX_BODY {
                return Err("request body is too large".into());
            }
        }
        body.truncate(content_length);
    }
    Ok(Request {
        method,
        target,
        version,
        headers,
        body,
    })
}

async fn read_chunked_body<S>(
    client: &mut S,
    mut body: Vec<u8>,
    buffer: &mut [u8],
) -> Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut offset = 0usize;
    loop {
        let line_end = loop {
            if let Some(index) = body[offset..]
                .windows(2)
                .position(|window| window == b"\r\n")
            {
                break offset + index;
            }
            if body.len() > MAX_BODY {
                return Err("chunked request body too large".into());
            }
            let n = client.read(buffer).await?;
            if n == 0 {
                return Err("truncated chunk size".into());
            }
            body.extend_from_slice(&buffer[..n]);
        };
        let size = std::str::from_utf8(&body[offset..line_end])?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size =
            usize::from_str_radix(size, 16).map_err(|_| format!("invalid chunk size: {size}"))?;
        offset = line_end + 2;
        if size == 0 {
            loop {
                if body.len() >= offset + 2 && &body[offset..offset + 2] == b"\r\n" {
                    offset += 2;
                    break;
                }
                if let Some(index) = body[offset..]
                    .windows(2)
                    .position(|window| window == b"\r\n")
                {
                    offset += index + 2;
                    continue;
                }
                let n = client.read(buffer).await?;
                if n == 0 {
                    return Err("truncated chunk trailer".into());
                }
                body.extend_from_slice(&buffer[..n]);
            }
            body.truncate(offset);
            return Ok(body);
        }
        let end = offset
            .checked_add(size)
            .and_then(|end| end.checked_add(2))
            .ok_or("chunk size overflow")?;
        while body.len() < end {
            let n = client.read(buffer).await?;
            if n == 0 {
                return Err("truncated chunk data".into());
            }
            body.extend_from_slice(&buffer[..n]);
            if body.len() > MAX_BODY {
                return Err("chunked request body too large".into());
            }
        }
        if &body[end - 2..end] != b"\r\n" {
            return Err("chunk is missing its trailing CRLF".into());
        }
        offset = end;
    }
}

fn split_absolute(target: &str, headers: &[(String, String)]) -> Result<(String, String, String)> {
    if let Some(rest) = target.strip_prefix("http://") {
        let (authority, path) = match rest.find('/') {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, "/"),
        };
        return Ok((authority.to_string(), path.to_string(), "http".to_string()));
    }
    if target.starts_with('/') {
        let host = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("host"))
            .map(|(_, value)| value.clone())
            .ok_or("request is missing a Host header")?;
        return Ok((host, target.to_string(), "http".to_string()));
    }
    Err(format!("unsupported request target: {target}").into())
}

fn authority_with_port(authority: &str, default_port: u16) -> Result<String> {
    if authority.is_empty() {
        return Err("empty authority".into());
    }
    if let Ok(addr) = authority.parse::<SocketAddr>() {
        return Ok(addr.to_string());
    }
    if authority.starts_with('[') {
        let end = authority.find(']').ok_or("malformed IPv6 authority")?;
        let host = &authority[1..end];
        let port = authority[end + 1..]
            .strip_prefix(':')
            .and_then(|port| port.parse::<u16>().ok())
            .unwrap_or(default_port);
        return Ok(SocketAddr::new(host.parse()?, port).to_string());
    }
    if authority.matches(':').count() == 1 {
        if let Some((host, port)) = authority.rsplit_once(':') {
            if let Ok(port) = port.parse::<u16>() {
                return Ok(format!("{host}:{port}"));
            }
        }
    }
    Ok(format!("{authority}:{default_port}"))
}

async fn resolve_authority(target: &str, options: &HttpProxyOptions) -> Result<String> {
    if target.parse::<SocketAddr>().is_ok() {
        return Ok(target.to_string());
    }
    let (host, port) = target
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid authority: {target}"))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| format!("invalid port in authority: {target}"))?;
    if !options.resolve_locally {
        if let Some(dns) = &options.dns {
            let mut addresses = dns.resolve(host).await?;
            addresses.sort_by_key(|ip| ip.is_ipv6());
            let ip = addresses
                .first()
                .ok_or_else(|| format!("no in-tunnel address found for {host}"))?;
            return Ok(SocketAddr::new(*ip, port).to_string());
        }
        return Ok(target.to_string());
    }
    if !options.system_dns {
        if let Some(dns) = &options.local_dns {
            let mut addresses = dns.resolve(host).await?;
            addresses.sort_by_key(|ip| ip.is_ipv6());
            let ip = addresses
                .first()
                .ok_or_else(|| format!("no address found for {host}"))?;
            return Ok(SocketAddr::new(*ip, port).to_string());
        }
    }
    let mut addresses = tokio::net::lookup_host((host, port)).await?;
    addresses
        .next()
        .map(|addr| addr.to_string())
        .ok_or_else(|| format!("no address found for {host}").into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn preserves_chunked_request_bodies() {
        let encoded = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Test: yes\r\n\r\n";
        let (mut client, mut server) = tokio::io::duplex(1024);
        let expected = encoded.to_vec();
        tokio::spawn(async move {
            server.write_all(encoded).await.unwrap();
        });
        let mut buffer = [0u8; 16];
        let body = read_chunked_body(&mut client, Vec::new(), &mut buffer)
            .await
            .unwrap();
        assert_eq!(body, expected);
    }
}
