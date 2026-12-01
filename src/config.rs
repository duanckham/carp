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
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            let existed = parent.exists();
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            if !existed {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
            }
        }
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

    pub fn endpoint_candidates(&self, ipv6: bool, port: u16, http2: bool) -> Vec<SocketAddr> {
        let mut candidates = Vec::new();
        let mut push = |raw: &str, port| {
            if let Ok(mut address) = parse_host_port(raw, port) {
                address.set_port(port);
                if !candidates.contains(&address) {
                    candidates.push(address);
                }
            }
        };
        let (preferred, alternate) = if http2 {
            let preferred = if ipv6 {
                self.endpoint_h2_v6.as_str()
            } else if self.endpoint_h2_v4.is_empty() {
                DEFAULT_ENDPOINT_H2_V4
            } else {
                self.endpoint_h2_v4.as_str()
            };
            let alternate = if ipv6 {
                if self.endpoint_h2_v4.is_empty() {
                    DEFAULT_ENDPOINT_H2_V4
                } else {
                    self.endpoint_h2_v4.as_str()
                }
            } else {
                self.endpoint_h2_v6.as_str()
            };
            (preferred, alternate)
        } else if ipv6 {
            (self.endpoint_v6.as_str(), self.endpoint_v4.as_str())
        } else {
            (self.endpoint_v4.as_str(), self.endpoint_v6.as_str())
        };
        push(preferred, port);
        push(alternate, port);
        if port == 443 {
            push(preferred, 500);
            push(alternate, 500);
        }
        candidates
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

    #[test]
    fn endpoint_candidates_race_families_and_fallback_port() {
        let config = Config {
            endpoint_v4: "162.159.198.1".to_string(),
            endpoint_v6: "2606:4700:103::1".to_string(),
            ..Config::default()
        };
        let candidates = config.endpoint_candidates(false, 443, false);
        assert_eq!(candidates[0], "162.159.198.1:443".parse().unwrap());
        assert_eq!(candidates[1], "[2606:4700:103::1]:443".parse().unwrap());
        assert_eq!(candidates[2], "162.159.198.1:500".parse().unwrap());
        assert_eq!(candidates[3], "[2606:4700:103::1]:500".parse().unwrap());
        assert_eq!(candidates.len(), 4);
        assert_eq!(config.endpoint_candidates(false, 8443, false).len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn saves_private_material_with_user_only_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("carp-config-permissions-{}", std::process::id()));
        let path = dir.join("nested/config.json");
        Config::default().save(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let dir_mode = std::fs::metadata(dir.join("nested"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(dir_mode & 0o777, 0o700);
        let _ = std::fs::remove_dir_all(dir);
    }
}
