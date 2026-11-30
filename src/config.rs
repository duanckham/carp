use crate::Result;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::Path;

pub const DEFAULT_ENDPOINT_H2_V4: &str = "162.159.198.2";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub endpoint_v4: String,
    #[serde(default)]
    pub endpoint_v6: String,
    #[serde(default)]
    pub endpoint_h2_v4: String,
    #[serde(default)]
    pub endpoint_h2_v6: String,
    #[serde(default)]
    pub endpoint_pub_key: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub access_token: String,
    #[serde(default)]
    pub ipv4: String,
    #[serde(default)]
    pub ipv6: String,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let raw = serde_json::to_string_pretty(self)?;
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            use std::os::unix::fs::PermissionsExt;

            let mut options = std::fs::OpenOptions::new();
            options.create(true).truncate(true).write(true).mode(0o600);
            let mut file = options.open(path)?;
            file.write_all(raw.as_bytes())?;
            file.write_all(b"\n")?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        #[cfg(not(unix))]
        std::fs::write(path, raw + "\n")?;
        Ok(())
    }

    pub fn endpoint(&self, ipv6: bool, port: u16) -> Result<SocketAddr> {
        let raw = if ipv6 {
            &self.endpoint_v6
        } else {
            &self.endpoint_v4
        };
        let mut endpoint = parse_host_port(raw, port)?;
        endpoint.set_port(port);
        Ok(endpoint)
    }

    pub fn h2_endpoint(&self, ipv6: bool, port: u16) -> Result<SocketAddr> {
        let raw = if ipv6 {
            if self.endpoint_h2_v6.is_empty() {
                return Err("endpoint_h2_v6 is not configured".into());
            }
            &self.endpoint_h2_v6
        } else if self.endpoint_h2_v4.is_empty() {
            DEFAULT_ENDPOINT_H2_V4
        } else {
            &self.endpoint_h2_v4
        };
        let mut endpoint = parse_host_port(raw, port)?;
        endpoint.set_port(port);
        Ok(endpoint)
    }
}

pub fn parse_host_port(raw: &str, port: u16) -> Result<SocketAddr> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("endpoint address is empty".into());
    }
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let unbracketed = raw
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(raw);
    if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    Err(format!("invalid endpoint address: {raw}").into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bracketed_ipv6() {
        let addr = parse_host_port("[2606:4700::1]", 443).unwrap();
        assert_eq!(addr.port(), 443);
        assert!(addr.is_ipv6());
        let addr = parse_host_port("[2606:4700::1]:8443", 443).unwrap();
        assert_eq!(addr.port(), 8443);
    }

    #[test]
    fn strips_go_style_port_zero() {
        let addr = parse_host_port("162.159.198.1:0", 443).unwrap();
        assert_eq!(addr.to_string(), "162.159.198.1:0");
    }

    #[test]
    fn endpoint_uses_requested_port() {
        let config = Config {
            endpoint_v4: "162.159.198.1:443".to_string(),
            ..Config::default()
        };
        assert_eq!(config.endpoint(false, 8443).unwrap().port(), 8443);
    }

    #[cfg(unix)]
    #[test]
    fn saves_private_material_with_user_only_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let path = std::env::temp_dir().join(format!(
            "carp-config-permissions-{}.json",
            std::process::id()
        ));
        Config::default().save(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let _ = std::fs::remove_file(path);
    }
}
