use crate::config::Config;
use crate::http1;
use crate::Result;
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::fmt;

pub const API_HOST: &str = "api.cloudflareclient.com";
pub const API_VERSION: &str = "v0a4471";
pub const CONNECT_SNI: &str = "consumer-masque.cloudflareclient.com";
pub const L4_CONNECT_SNI: &str = "consumer-masque-proxy.cloudflareclient.com";
pub const CONNECT_AUTHORITY: &str = "cloudflareaccess.com";
pub const KEY_TYPE_CURVE25519: &str = "curve25519";
pub const KEY_TYPE_SECP256R1: &str = "secp256r1";
pub const TUNNEL_TYPE_WIREGUARD: &str = "wireguard";
pub const TUNNEL_TYPE_MASQUE: &str = "masque";

#[derive(Debug, Default, Serialize)]
pub struct Registration {
    pub key: String,
    pub install_id: String,
    pub fcm_token: String,
    pub tos: String,
    pub model: String,
    pub serial_number: String,
    pub os_version: String,
    pub key_type: String,
    pub tunnel_type: String,
    pub locale: String,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct AccountData {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub config: DeviceConfig,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct DeviceConfig {
    #[serde(default)]
    pub peers: Vec<Peer>,
    #[serde(default)]
    pub interface: Interface,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct Interface {
    #[serde(default)]
    pub addresses: Addresses,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct Addresses {
    #[serde(default)]
    pub v4: String,
    #[serde(default)]
    pub v6: String,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct Peer {
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub endpoint: PeerEndpoint,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct PeerEndpoint {
    #[serde(default)]
    pub v4: String,
    #[serde(default)]
    pub v6: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub ports: Vec<u16>,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct Account {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub account_type: String,
    #[serde(default)]
    pub created: String,
    #[serde(default)]
    pub updated: String,
    #[serde(default)]
    pub managed: String,
    #[serde(default)]
    pub organization: String,
    #[serde(default)]
    pub premium_data: i64,
    #[serde(default)]
    pub quota: i64,
    #[serde(default)]
    pub warp_plus: bool,
    #[serde(default)]
    pub referral_count: i64,
    #[serde(default)]
    pub referral_renewal_countdown: i64,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub license: String,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct Device {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub model: String,
    #[serde(default, rename = "type")]
    pub device_type: String,
    #[serde(default)]
    pub created: String,
    #[serde(default)]
    pub activated: String,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub role: String,
}

#[derive(Debug, Deserialize)]
struct ApiErrorEnvelope {
    #[serde(default)]
    errors: Vec<ApiErrorItem>,
}

#[derive(Debug, Deserialize)]
struct ApiErrorItem {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
}

pub struct ApiError {
    pub status: u16,
    pub code: Option<i64>,
    pub message: String,
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(code) = self.code {
            write!(f, "API error {code}: {}", self.message)
        } else {
            write!(f, "API error (HTTP {}): {}", self.status, self.message)
        }
    }
}

impl fmt::Debug for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for ApiError {}

fn headers(extra: &[(&str, String)]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = vec![
        ("Accept".to_string(), "*/*".to_string()),
        ("CF-Client-Version".to_string(), "a-6.35-4471".to_string()),
        (
            "Content-Type".to_string(),
            "application/json; charset=UTF-8".to_string(),
        ),
        ("User-Agent".to_string(), "WARP for Android".to_string()),
    ];
    for (name, value) in extra {
        out.push((name.to_string(), value.clone()));
    }
    out
}

async fn call(
    method: &str,
    path: &str,
    extra: &[(&str, String)],
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>)> {
    http1::request(method, API_HOST, path, &headers(extra), body).await
}

fn api_error(status: u16, body: &[u8]) -> ApiError {
    let parsed: Option<ApiErrorEnvelope> = serde_json::from_slice(body).ok();
    let item = parsed.and_then(|envelope| envelope.errors.into_iter().next());
    ApiError {
        status,
        code: item.as_ref().map(|item| item.code),
        message: item
            .map(|item| item.message)
            .filter(|message| !message.is_empty())
            .unwrap_or_else(|| "unexpected response".to_string()),
    }
}

pub async fn register(
    model: &str,
    locale: &str,
    jwt: Option<&str>,
    accept_tos: bool,
) -> Result<AccountData> {
    if !accept_tos {
        let accepted = tokio::task::spawn_blocking(|| {
            use std::io::{stdin, stdout, Write};
            print!(
                "You must accept the Terms of Service (https://www.cloudflare.com/application/terms/) to register. Do you agree? (y/n): "
            );
            let _ = stdout().flush();
            let mut answer = String::new();
            stdin().read_line(&mut answer).map(|_| answer)
        })
        .await??;
        if accepted.trim() != "y" {
            return Err("user did not accept the Terms of Service".into());
        }
    }

    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|e| e.to_string())?;
    let mut serial = [0u8; 8];
    getrandom::fill(&mut serial).map_err(|e| e.to_string())?;

    let registration = Registration {
        key: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, key),
        install_id: String::new(),
        fcm_token: String::new(),
        tos: Local::now().format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string(),
        model: model.to_string(),
        serial_number: hex(&serial),
        os_version: String::new(),
        key_type: KEY_TYPE_CURVE25519.to_string(),
        tunnel_type: TUNNEL_TYPE_WIREGUARD.to_string(),
        locale: locale.to_string(),
    };
    let body = serde_json::to_vec(&registration)?;
    let mut extra = Vec::new();
    if let Some(jwt) = jwt.filter(|jwt| !jwt.is_empty()) {
        extra.push(("CF-Access-Jwt-Assertion", jwt.to_string()));
    }
    let path = format!("/{API_VERSION}/reg");
    let (status, body) = call("POST", &path, &extra, Some(&body)).await?;
    if status != 200 {
        return Err(api_error(status, &body).into());
    }
    Ok(serde_json::from_slice(&body)?)
}

pub async fn enroll_key(
    device_id: &str,
    token: &str,
    public_key_der: &[u8],
    name: Option<&str>,
) -> Result<AccountData> {
    #[derive(Serialize)]
    struct Update<'a> {
        key: String,
        key_type: &'a str,
        tunnel_type: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<&'a str>,
    }
    let update = Update {
        key: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, public_key_der),
        key_type: KEY_TYPE_SECP256R1,
        tunnel_type: TUNNEL_TYPE_MASQUE,
        name,
    };
    let path = format!("/{API_VERSION}/reg/{device_id}");
    let (status, body) = call(
        "PATCH",
        &path,
        &[("Authorization", format!("Bearer {token}"))],
        Some(&serde_json::to_vec(&update)?),
    )
    .await?;
    if status != 200 {
        return Err(api_error(status, &body).into());
    }
    Ok(serde_json::from_slice(&body)?)
}

pub async fn get_account(device_id: &str, token: &str) -> Result<Account> {
    let path = format!("/{API_VERSION}/reg/{device_id}/account");
    let (status, body) = call(
        "GET",
        &path,
        &[("Authorization", format!("Bearer {token}"))],
        None,
    )
    .await?;
    if status != 200 {
        return Err(api_error(status, &body).into());
    }
    Ok(serde_json::from_slice(&body)?)
}

pub async fn update_license(device_id: &str, token: &str, license: &str) -> Result<()> {
    let path = format!("/{API_VERSION}/reg/{device_id}/account");
    let body = serde_json::to_vec(&serde_json::json!({ "license": license }))?;
    let (status, body) = call(
        "PUT",
        &path,
        &[("Authorization", format!("Bearer {token}"))],
        Some(&body),
    )
    .await?;
    if status != 200 {
        return Err(api_error(status, &body).into());
    }
    Ok(())
}

pub async fn delete_license(device_id: &str, token: &str) -> Result<()> {
    let path = format!("/{API_VERSION}/reg/{device_id}/account");
    let (status, body) = call(
        "DELETE",
        &path,
        &[("Authorization", format!("Bearer {token}"))],
        None,
    )
    .await?;
    if status != 200 {
        return Err(api_error(status, &body).into());
    }
    Ok(())
}

pub async fn get_devices(device_id: &str, token: &str) -> Result<Vec<Device>> {
    let path = format!("/{API_VERSION}/reg/{device_id}/account/devices");
    let (status, body) = call(
        "GET",
        &path,
        &[("Authorization", format!("Bearer {token}"))],
        None,
    )
    .await?;
    if status != 200 {
        return Err(api_error(status, &body).into());
    }
    Ok(serde_json::from_slice(&body)?)
}

pub fn config_from_enrollment(
    device_id: &str,
    token: &str,
    private_key_der: &[u8],
    account: &AccountData,
) -> Result<Config> {
    let peer = account
        .config
        .peers
        .first()
        .ok_or("enrollment response did not contain a peer")?;
    Ok(Config {
        private_key: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            private_key_der,
        ),
        endpoint_v4: normalize_endpoint(&peer.endpoint.v4)?,
        endpoint_v6: normalize_endpoint(&peer.endpoint.v6)?,
        endpoint_h2_v4: crate::config::DEFAULT_ENDPOINT_H2_V4.to_string(),
        endpoint_h2_v6: String::new(),
        endpoint_pub_key: peer.public_key.clone(),
        id: device_id.to_string(),
        access_token: token.to_string(),
        ipv4: account.config.interface.addresses.v4.clone(),
        ipv6: account.config.interface.addresses.v6.clone(),
    })
}

pub fn normalize_endpoint(raw: &str) -> Result<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(String::new());
    }
    let addr = crate::config::parse_host_port(raw, 0)?;
    Ok(addr.ip().to_string())
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_enrollment_payload() {
        let raw = br#"{
            "id":"device",
            "token":"secret",
            "config":{
                "peers":[{"public_key":"-----BEGIN PUBLIC KEY-----","endpoint":{"v4":"162.159.198.1:0","v6":"[2606:4700::1]:0"}}],
                "interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700::2"}}
            }
        }"#;
        let data: AccountData = serde_json::from_slice(raw).unwrap();
        let cfg = config_from_enrollment("device", "secret", &[1, 2], &data).unwrap();
        assert_eq!(cfg.endpoint_v4, "162.159.198.1");
        assert_eq!(cfg.endpoint_v6, "2606:4700::1");
        assert_eq!(cfg.ipv4, "172.16.0.2");
    }

    #[test]
    fn formats_serial_as_hex() {
        assert_eq!(hex(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");
    }

    #[test]
    fn normalizes_endpoints_with_or_without_ports() {
        assert_eq!(
            normalize_endpoint("162.159.198.1:0").unwrap(),
            "162.159.198.1"
        );
        assert_eq!(
            normalize_endpoint("162.159.198.1").unwrap(),
            "162.159.198.1"
        );
        assert_eq!(
            normalize_endpoint("[2606:4700::1]:0").unwrap(),
            "2606:4700::1"
        );
    }

    #[test]
    fn parses_device_type_from_api_field() {
        let raw = br#"[{"id":"device","type":"android","model":"PC","active":true}]"#;
        let devices: Vec<Device> = serde_json::from_slice(raw).unwrap();
        assert_eq!(devices[0].device_type, "android");
    }
}
