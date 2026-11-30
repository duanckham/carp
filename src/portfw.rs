use crate::dns::InTunnelDns;
use crate::masque::relay_stream;
use crate::tcp::TunnelClient;
use crate::{log_info, log_warn, Result};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
pub struct PortMapping {
    pub bind: String,
    pub local_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
}

pub fn parse_mapping(raw: &str) -> Result<PortMapping> {
    let (prefix_and_host, remote_port) = split_last_field(raw)
        .ok_or("invalid port mapping (expected [bind:]local:remote_host:remote_port)")?;
    let (prefix, remote_host) = split_last_field(prefix_and_host)
        .ok_or("invalid port mapping (expected [bind:]local:remote_host:remote_port)")?;
    if remote_host.is_empty() {
        return Err("empty remote host".into());
    }
    let remote_port = remote_port.parse::<u16>()?;
    if remote_port == 0 {
        return Err("remote port must be in 1..=65535".into());
    }
    let (bind, local_port) = split_local(prefix)?;
    Ok(PortMapping {
        bind,
        local_port,
        remote_host: remote_host.to_string(),
        remote_port,
    })
}

fn split_last_field(value: &str) -> Option<(&str, &str)> {
    let bytes = value.as_bytes();
    let mut depth = 0usize;
    for index in (0..bytes.len()).rev() {
        match bytes[index] {
            b']' => depth += 1,
            b'[' => depth = depth.saturating_sub(1),
            b':' if depth == 0 => {
                return Some((&value[..index], &value[index + 1..]));
            }
            _ => {}
        }
    }
    None
}

fn split_local(prefix: &str) -> Result<(String, u16)> {
    let (bind, port) = if let Some(rest) = prefix.strip_prefix('[') {
        let end = rest.find(']').ok_or("malformed bracketed bind address")?;
        let port = rest[end + 1..]
            .strip_prefix(':')
            .ok_or("missing local port")?;
        (rest[..end].to_string(), port)
    } else if let Some((bind, port)) = prefix.rsplit_once(':') {
        if bind.contains(':') {
            return Err("IPv6 bind addresses must be enclosed in brackets".into());
        }
        (bind.to_string(), port)
    } else {
        ("localhost".to_string(), prefix)
    };
    let local_port = port.parse::<u16>()?;
    if local_port == 0 {
        return Err("local port must be in 1..=65535".into());
    }
    let bind = match bind.as_str() {
        "*" => "0.0.0.0".to_string(),
        bind => bind.to_string(),
    };
    Ok((bind, local_port))
}

fn join_authority(host: &str, port: u16) -> Result<String> {
    if host.starts_with('[') {
        return Ok(format!("{host}:{port}"));
    }
    if host.contains(':') {
        return Ok(format!("[{host}]:{port}"));
    }
    Ok(format!("{host}:{port}"))
}

async fn resolve_remote(host: &str, port: u16, dns: Option<&InTunnelDns>) -> Result<String> {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.parse::<IpAddr>().is_ok() {
        return join_authority(host, port);
    }
    if let Some(dns) = dns {
        let addresses = dns.resolve(host).await?;
        if let Some(address) = addresses.first() {
            return Ok(std::net::SocketAddr::new(*address, port).to_string());
        }
    }
    let mut addresses = tokio::net::lookup_host((host, port)).await?;
    addresses
        .next()
        .map(|address| address.to_string())
        .ok_or_else(|| format!("no address found for {host}").into())
}

pub async fn start_local(
    client: Arc<TunnelClient>,
    dns: Option<Arc<InTunnelDns>>,
    mapping: PortMapping,
) -> Result<()> {
    let bind = join_authority(&mapping.bind, mapping.local_port)?;
    let target = resolve_remote(&mapping.remote_host, mapping.remote_port, dns.as_deref()).await?;
    let listener = TcpListener::bind(&bind).await?;
    log_info!("Local forwarding: listening on {bind}, forwarding to {target}");
    loop {
        let (mut local, peer) = listener.accept().await?;
        let client = client.clone();
        let target = target.clone();
        tokio::spawn(async move {
            match client.dial(&target).await {
                Ok(mut remote) => {
                    if let Err(err) = relay_stream(&mut local, &mut remote).await {
                        log_warn!("portfw {peer} -> {target}: {err}");
                    }
                }
                Err(err) => log_warn!("portfw {peer} -> {target}: {err}"),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_short_and_long_forms() {
        let mapping = parse_mapping("8080:example.com:80").unwrap();
        assert_eq!(mapping.bind, "localhost");
        assert_eq!(mapping.local_port, 8080);
        assert_eq!(mapping.remote_host, "example.com");

        let mapping = parse_mapping("127.0.0.1:9000:10.0.0.1:443").unwrap();
        assert_eq!(mapping.bind, "127.0.0.1");
        assert_eq!(mapping.local_port, 9000);

        let mapping = parse_mapping("[::1]:9001:[::1]:443").unwrap();
        assert_eq!(mapping.bind, "::1");
        assert_eq!(mapping.remote_host, "[::1]");
    }

    #[test]
    fn rejects_bad_mapping() {
        assert!(parse_mapping("8080").is_err());
        assert!(parse_mapping("8080:host").is_err());
        assert!(parse_mapping("8080:host:0").is_err());
    }
}
