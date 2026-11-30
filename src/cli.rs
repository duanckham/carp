use crate::cloudflare::{self, CONNECT_SNI};
use crate::config::Config;
use crate::keys::{self, Identity};
use crate::masque::{HookScope, IpConnection, Proxy, ProxyHooks};
use crate::tcp::{Network, TunnelClient};
use crate::tun::{self, TunOptions};
use crate::tunnel::{self, TunnelOptions};
use crate::udp::{Link, UdpTunnel};
use crate::{http_proxy, portfw, socks5};
use crate::{log_info, log_warn, Result};
use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

struct Spec {
    long: &'static str,
    short: Option<&'static str>,
    value: bool,
}

fn flag(long: &'static str, short: Option<&'static str>) -> Spec {
    Spec {
        long,
        short,
        value: false,
    }
}

fn opt(long: &'static str, short: Option<&'static str>) -> Spec {
    Spec {
        long,
        short,
        value: true,
    }
}

struct Matches {
    values: HashMap<String, Vec<String>>,
}

impl Matches {
    fn get(&self, name: &str) -> Option<&str> {
        self.values
            .get(name)
            .and_then(|values| values.last())
            .map(String::as_str)
    }

    fn all(&self, name: &str) -> Vec<String> {
        self.values.get(name).cloned().unwrap_or_default()
    }

    fn has(&self, name: &str) -> bool {
        self.get_bool(name).unwrap_or(false)
    }

    fn get_bool(&self, name: &str) -> Option<bool> {
        self.get(name).and_then(|value| match value {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        })
    }
}

fn parse(args: &[String], specs: &[Spec]) -> Result<Matches> {
    let mut values: HashMap<String, Vec<String>> = HashMap::new();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--" {
            break;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value.to_string())),
                None => (long, None),
            };
            let spec = specs
                .iter()
                .find(|spec| spec.long == name)
                .ok_or_else(|| format!("unknown option --{name}"))?;
            if spec.value {
                let value = match inline {
                    Some(value) => value,
                    None => {
                        index += 1;
                        args.get(index)
                            .cloned()
                            .ok_or_else(|| format!("--{name} requires a value"))?
                    }
                };
                values.entry(spec.long.to_string()).or_default().push(value);
            } else {
                match inline.as_deref() {
                    Some("true") | None => {
                        values
                            .entry(spec.long.to_string())
                            .or_default()
                            .push("true".to_string());
                    }
                    Some("false") => {
                        values
                            .entry(spec.long.to_string())
                            .or_default()
                            .push("false".to_string());
                    }
                    Some(value) => {
                        return Err(format!("invalid boolean value for --{name}: {value}").into())
                    }
                }
            }
        } else if arg.starts_with('-') && arg.len() > 1 {
            let mut rest = &arg[1..];
            while !rest.is_empty() {
                let short = rest
                    .chars()
                    .next()
                    .ok_or_else(|| format!("unknown option {arg}"))?;
                let mut chars = rest.chars();
                chars.next();
                let remainder = chars.as_str();
                let spec = specs
                    .iter()
                    .find(|spec| spec.short.is_some_and(|name| name == short.to_string()))
                    .ok_or_else(|| format!("unknown option -{short}"))?;
                if spec.value {
                    let value = if remainder.is_empty() {
                        index += 1;
                        args.get(index)
                            .cloned()
                            .ok_or_else(|| format!("-{short} requires a value"))?
                    } else {
                        remainder.to_string()
                    };
                    values.entry(spec.long.to_string()).or_default().push(value);
                    break;
                }
                if let Some(value) = remainder.strip_prefix('=') {
                    let value = match value {
                        "true" => "true",
                        "false" => "false",
                        _ => {
                            return Err(
                                format!("invalid boolean value for -{short}: {value}").into()
                            )
                        }
                    };
                    values
                        .entry(spec.long.to_string())
                        .or_default()
                        .push(value.to_string());
                    break;
                }
                values
                    .entry(spec.long.to_string())
                    .or_default()
                    .push("true".to_string());
                rest = remainder;
            }
        }
        index += 1;
    }
    Ok(Matches { values })
}

pub async fn run() -> Result<()> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let (config_path, rest) = extract_config(&raw)?;
    let Some(command) = rest.first().cloned() else {
        print_help();
        return Ok(());
    };
    let args = &rest[1..];
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        print_command_help(&command);
        return Ok(());
    }
    match command.as_str() {
        "register" => cmd_register(args, &config_path).await,
        "enroll" => cmd_enroll(args, &config_path).await,
        "account" => cmd_account(args, &config_path).await,
        "version" | "--version" | "-v" => {
            println!("carp version: {}", env!("CARGO_PKG_VERSION"));
            println!("Commit: {}", option_env!("CARP_COMMIT").unwrap_or("none"));
            println!(
                "Build Date: {}",
                option_env!("CARP_BUILD_DATE").unwrap_or("unknown")
            );
            Ok(())
        }
        "nativetun" => cmd_nativetun(args, &config_path).await,
        "socks" => cmd_proxy(args, &config_path, ProxyMode::Socks, true).await,
        "l4-socks" => cmd_proxy(args, &config_path, ProxyMode::Socks, false).await,
        "http-proxy" => cmd_proxy(args, &config_path, ProxyMode::Http, true).await,
        "l4-http-proxy" => cmd_proxy(args, &config_path, ProxyMode::Http, false).await,
        "portfw" => cmd_portfw(args, &config_path).await,
        "completion" => cmd_completion(args),
        "help" | "--help" | "-h" => {
            match args.first() {
                Some(command) => print_command_help(command),
                None => print_help(),
            }
            Ok(())
        }
        other => Err(format!("unknown command: {other}").into()),
    }
}

fn extract_config(args: &[String]) -> Result<(String, Vec<String>)> {
    let mut path = "config.json".to_string();
    let mut rest = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "-c" || arg == "--config" {
            index += 1;
            path = args.get(index).cloned().ok_or("--config requires a path")?;
        } else if let Some(value) = arg.strip_prefix("--config=") {
            path = value.to_string();
        } else if let Some(value) = arg.strip_prefix("-c").filter(|value| !value.is_empty()) {
            path = value.to_string();
        } else {
            rest.push(arg.clone());
        }
        index += 1;
    }
    Ok((path, rest))
}

fn load_config(path: &str) -> Result<Config> {
    if !Path::new(path).exists() {
        return Err(format!("config file not found: {path}. Run `carp register` first.").into());
    }
    Config::load(Path::new(path))
}

fn identity(config: &Config) -> Result<Identity> {
    Identity::from_config(config)
}

fn pinned(config: &Config, insecure: bool) -> Result<Option<Vec<u8>>> {
    if insecure {
        log_warn!("--insecure is set, endpoint certificate pinning is disabled");
        Ok(None)
    } else {
        Ok(Some(keys::pinned_spki_from_config(config)?))
    }
}

fn prompt(question: &str) -> Result<String> {
    print!("{question}");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(answer.trim().to_string())
}

async fn cmd_register(args: &[String], config_path: &str) -> Result<()> {
    let matches = parse(
        args,
        &[
            opt("name", Some("n")),
            opt("locale", Some("l")),
            opt("model", Some("m")),
            opt("jwt", None),
            flag("accept-tos", Some("a")),
        ],
    )?;
    if Path::new(config_path).exists() {
        let answer = prompt("You already have a config. Do you want to overwrite it? (y/n) ")?;
        if answer != "y" {
            return Ok(());
        }
    }
    let model = matches.get("model").unwrap_or("PC");
    let locale = matches.get("locale").unwrap_or("en_US");
    log_info!("Registering with locale {locale} and model {model}");
    let account =
        cloudflare::register(model, locale, matches.get("jwt"), matches.has("accept-tos")).await?;

    log_info!("Enrolling device key...");
    let identity = Identity::generate()?;
    let updated = cloudflare::enroll_key(
        &account.id,
        &account.token,
        &identity.spki_der,
        matches.get("name").filter(|name| !name.is_empty()),
    )
    .await?;
    let sec1 = identity.secret().to_sec1_der()?;
    let config =
        cloudflare::config_from_enrollment(&updated.id, &account.token, sec1.as_slice(), &updated)?;
    config.save(Path::new(config_path))?;
    log_info!("Successful registration. Config saved to {config_path}");
    Ok(())
}

async fn cmd_enroll(args: &[String], config_path: &str) -> Result<()> {
    let matches = parse(
        args,
        &[opt("name", Some("n")), flag("regen-key", Some("r"))],
    )?;
    let mut config = load_config(config_path)?;
    let identity = if matches.has("regen-key") {
        log_info!("Regenerating key pair...");
        Identity::generate()?
    } else {
        identity(&config)?
    };
    log_info!("Enrolling device key...");
    let updated = match cloudflare::enroll_key(
        &config.id,
        &config.access_token,
        &identity.spki_der,
        matches.get("name").filter(|name| !name.is_empty()),
    )
    .await
    {
        Ok(updated) => updated,
        Err(err) if err.to_string().contains("1001") => {
            let answer = prompt("Invalid public key detected. Regenerate key? (y/n): ")?;
            if answer != "y" {
                return Err(err);
            }
            let identity = Identity::generate()?;
            let updated = cloudflare::enroll_key(
                &config.id,
                &config.access_token,
                &identity.spki_der,
                matches.get("name").filter(|name| !name.is_empty()),
            )
            .await?;
            save_enrollment(&mut config, config_path, &identity, &updated)?;
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    save_enrollment(&mut config, config_path, &identity, &updated)?;
    Ok(())
}

fn save_enrollment(
    config: &mut Config,
    config_path: &str,
    identity: &Identity,
    updated: &cloudflare::AccountData,
) -> Result<()> {
    let sec1 = identity.secret().to_sec1_der()?;
    let fresh = cloudflare::config_from_enrollment(
        &updated.id,
        &config.access_token,
        sec1.as_slice(),
        updated,
    )?;
    let h2_v4 = if config.endpoint_h2_v4.is_empty() {
        fresh.endpoint_h2_v4
    } else {
        config.endpoint_h2_v4.clone()
    };
    let h2_v6 = if config.endpoint_h2_v6.is_empty() {
        fresh.endpoint_h2_v6
    } else {
        config.endpoint_h2_v6.clone()
    };
    config.private_key = fresh.private_key;
    config.endpoint_v4 = fresh.endpoint_v4;
    config.endpoint_v6 = fresh.endpoint_v6;
    config.endpoint_h2_v4 = h2_v4;
    config.endpoint_h2_v6 = h2_v6;
    config.endpoint_pub_key = fresh.endpoint_pub_key;
    config.id = fresh.id;
    config.ipv4 = fresh.ipv4;
    config.ipv6 = fresh.ipv6;
    config.save(Path::new(config_path))?;
    log_info!("Successful enrollment. Config saved to {config_path}");
    Ok(())
}

async fn cmd_account(args: &[String], config_path: &str) -> Result<()> {
    let Some(subcommand) = args.first() else {
        return Err("usage: carp account <info|devices|set|reset>".into());
    };
    let config = load_config(config_path)?;
    match subcommand.as_str() {
        "info" => {
            let account = cloudflare::get_account(&config.id, &config.access_token).await?;
            println!("Account ID: {}", account.id);
            if !account.account_type.is_empty() {
                println!("Type: {}", account.account_type);
            }
            if !account.created.is_empty() {
                println!("Created: {}", formatted_timestamp(&account.created));
            }
            if !account.updated.is_empty() {
                println!("Updated: {}", formatted_timestamp(&account.updated));
            }
            if !account.managed.is_empty() {
                println!("Managed: {}", formatted_timestamp(&account.managed));
            }
            if !account.organization.is_empty() {
                println!("Organization: {}", account.organization);
            }
            if !account.role.is_empty() {
                println!("Role: {}", account.role);
            }
            if !account.license.is_empty() {
                println!("Licence Key: {}", account.license);
            }
            if account.premium_data > 0 {
                println!("Premium Data: {}", account.premium_data);
            }
            if account.quota > 0 {
                println!("Quota: {}", account.quota);
            }
            if account.referral_count > 0 {
                println!("Referral Count: {}", account.referral_count);
            }
            if account.referral_renewal_countdown > 0 {
                println!(
                    "Referral Renewal Countdown: {}",
                    account.referral_renewal_countdown
                );
            }
            Ok(())
        }
        "devices" => {
            let devices = cloudflare::get_devices(&config.id, &config.access_token).await?;
            for (index, device) in devices.iter().enumerate() {
                println!("Device #{}:", index + 1);
                println!("\tID:\t{}", device.id);
                if !device.device_type.is_empty() {
                    println!("\tType:\t{}", device.device_type);
                }
                if !device.name.is_empty() {
                    println!("\tName:\t{}", device.name);
                }
                if !device.model.is_empty() {
                    println!("\tModel:\t{}", device.model);
                }
                if !device.created.is_empty() {
                    println!("\tCreated:\t{}", formatted_timestamp(&device.created));
                }
                if !device.activated.is_empty() {
                    println!("\tActivated:\t{}", formatted_timestamp(&device.activated));
                }
                println!("\tActive:\t{}", device.active);
                if !device.role.is_empty() {
                    println!("\tRole:\t{}", device.role);
                }
            }
            Ok(())
        }
        "set" => {
            let license = args.get(1).ok_or("usage: carp account set <LICENSE-KEY>")?;
            cloudflare::update_license(&config.id, &config.access_token, license).await?;
            log_info!("Licence key successfully changed");
            Ok(())
        }
        "reset" => {
            cloudflare::delete_license(&config.id, &config.access_token).await?;
            log_info!("Licence key successfully removed");
            Ok(())
        }
        other => Err(format!("unknown account command: {other}").into()),
    }
}

fn proxy_specs(full_stack: bool) -> Vec<Spec> {
    let mut specs = vec![
        opt("bind", Some("b")),
        opt("port", Some("p")),
        opt("username", Some("u")),
        opt("password", Some("w")),
        opt("connect-port", Some("P")),
        opt("dns", Some("d")),
        opt("dns-timeout", Some("t")),
        flag("ipv6", Some("6")),
        opt("sni-address", Some("s")),
        opt("keepalive-period", Some("k")),
        opt("initial-packet-size", Some("i")),
        flag("insecure", None),
        flag("local-dns", Some("l")),
        flag("system-dns", None),
        opt("on-connect", None),
        opt("on-disconnect", None),
    ];
    if full_stack {
        specs.extend([
            flag("no-tunnel-ipv4", Some("F")),
            flag("no-tunnel-ipv6", Some("S")),
            opt("mtu", Some("m")),
            opt("reconnect-delay", Some("r")),
            opt("udp-timeout", None),
            flag("always-reconnect", None),
            flag("http2", None),
        ]);
    }
    specs
}

enum ProxyMode {
    Socks,
    Http,
}

fn mode_name(mode: &ProxyMode, full_stack: bool) -> &'static str {
    match (mode, full_stack) {
        (ProxyMode::Socks, true) => "socks",
        (ProxyMode::Socks, false) => "l4-socks",
        (ProxyMode::Http, true) => "http-proxy",
        (ProxyMode::Http, false) => "l4-http-proxy",
    }
}

async fn cmd_proxy(
    args: &[String],
    config_path: &str,
    mode: ProxyMode,
    full_stack: bool,
) -> Result<()> {
    let matches = parse(args, &proxy_specs(full_stack))?;
    let config = load_config(config_path)?;
    let identity = identity(&config)?;
    let insecure = matches.has("insecure");
    let pin = pinned(&config, insecure)?;
    let connect_port = number::<u16>(&matches, "connect-port", 443)?;
    let ipv6 = matches.has("ipv6");
    let http2 = matches.has("http2");
    if http2 && !full_stack {
        return Err("--http2 applies to the full socks and http-proxy modes".into());
    }
    let endpoint = if http2 {
        config.h2_endpoint(ipv6, connect_port)?
    } else {
        config.endpoint(ipv6, connect_port)?
    };
    let keepalive = duration(&matches, "keepalive-period", Duration::from_secs(30))?;
    let initial = number::<u16>(&matches, "initial-packet-size", 0)?;
    let reconnect_delay = duration(&matches, "reconnect-delay", Duration::from_secs(1))?;
    let proxy_hooks = ProxyHooks {
        on_connect: matches.get("on-connect").unwrap_or("").to_string(),
        on_disconnect: matches.get("on-disconnect").unwrap_or("").to_string(),
        env: vec![
            (
                "CARP_MODE".to_string(),
                mode_name(&mode, full_stack).to_string(),
            ),
            ("CARP_IPV4".to_string(), config.ipv4.clone()),
            ("CARP_IPV6".to_string(), config.ipv6.clone()),
        ],
        scope: if full_stack {
            HookScope::Tunnel
        } else {
            HookScope::Stream
        },
    };
    let resolve_locally = matches.get_bool("local-dns").unwrap_or(!full_stack);
    let system_dns = resolve_locally && matches.has("system-dns");
    if matches.has("system-dns") && !resolve_locally {
        log_warn!("--system-dns only applies with --local-dns; ignoring");
    }
    let servers = dns_servers(&matches)?;
    let dns_timeout = duration(&matches, "dns-timeout", Duration::from_secs(2))?;
    let socks_mode = matches!(&mode, ProxyMode::Socks);
    let mtu = number::<usize>(&matches, "mtu", 1280)?;
    if !(576..=65_535).contains(&mtu) {
        return Err("MTU must be between 576 and 65535".into());
    }
    if full_stack && mtu != 1280 {
        log_warn!("MTU is not the default 1280; packet loss may occur");
    }
    let ipv4 = if full_stack && matches.has("no-tunnel-ipv4") {
        ""
    } else {
        &config.ipv4
    };
    let ipv6_tunnel = if full_stack && matches.has("no-tunnel-ipv6") {
        ""
    } else {
        &config.ipv6
    };
    let default_sni = if full_stack {
        CONNECT_SNI
    } else {
        crate::cloudflare::L4_CONNECT_SNI
    };
    let sni = matches
        .get("sni-address")
        .unwrap_or(default_sni)
        .to_string();
    let link = Link {
        identity: identity.clone(),
        sni: sni.clone(),
        pin: pin.clone(),
        endpoint,
        keepalive,
        initial_packet_size: initial,
        reconnect_delay,
        http2,
    };
    let client = if full_stack {
        let network = Network::start(
            link.clone(),
            ipv4,
            ipv6_tunnel,
            mtu,
            Vec::new(),
            proxy_hooks,
            matches.has("always-reconnect"),
        )?;
        TunnelClient::ip(network)
    } else {
        let proxy = Proxy::connect_with_hooks_and_sni(
            &identity,
            endpoint,
            pin.clone(),
            keepalive,
            initial,
            proxy_hooks,
            &sni,
        )
        .await?;
        TunnelClient::l4(Arc::new(proxy))
    };
    let udp_tunnel = if full_stack && (!resolve_locally || socks_mode) {
        Some(build_udp_tunnel(&config, &matches, link.clone()).await?)
    } else {
        None
    };
    let dns = if !resolve_locally && full_stack {
        let udp = udp_tunnel
            .clone()
            .ok_or("in-tunnel DNS requires a CONNECT-IP tunnel")?;
        Some(Arc::new(crate::dns::InTunnelDns::with_udp(
            client.clone(),
            udp,
            servers.clone(),
            dns_timeout,
        )?))
    } else {
        None
    };
    let local_dns = if resolve_locally && !system_dns {
        Some(Arc::new(crate::dns::LocalDns::new(servers, dns_timeout)))
    } else {
        None
    };
    let udp = socks_mode.then_some(udp_tunnel).flatten();
    let bind = matches.get("bind").unwrap_or("0.0.0.0");
    let default_port = match mode {
        ProxyMode::Socks => "1080",
        ProxyMode::Http => "8000",
    };
    let port = matches.get("port").unwrap_or(default_port);
    let bind_addr: SocketAddr = format!("{bind}:{port}").parse()?;
    let username = matches.get("username").unwrap_or("").to_string();
    let password = matches.get("password").unwrap_or("").to_string();

    let server = async {
        match mode {
            ProxyMode::Socks => {
                socks5::serve(
                    client.clone(),
                    socks5::SocksOptions {
                        bind: bind_addr,
                        username,
                        password,
                        resolve_locally,
                        dns: dns.clone(),
                        local_dns: local_dns.clone(),
                        system_dns,
                        udp,
                    },
                )
                .await
            }
            ProxyMode::Http => {
                http_proxy::serve(
                    client.clone(),
                    http_proxy::HttpProxyOptions {
                        bind: bind_addr,
                        username,
                        password,
                        resolve_locally,
                        dns,
                        local_dns,
                        system_dns,
                    },
                )
                .await
            }
        }
    };
    tokio::select! {
        result = server => result,
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}

async fn build_udp_tunnel(
    config: &Config,
    matches: &Matches,
    link: Link,
) -> Result<Arc<UdpTunnel>> {
    let tunnel = IpConnection::dial_with_mode(
        &link.identity,
        &link.sni,
        link.pin.clone(),
        link.endpoint,
        link.keepalive,
        link.initial_packet_size,
        link.http2,
    )
    .await?;
    let (datagrams, mut capsules) = tunnel.split();
    let idle_timeout = duration(matches, "udp-timeout", Duration::from_secs(60))?;
    let ipv4 = if matches.has("no-tunnel-ipv4") {
        ""
    } else {
        &config.ipv4
    };
    let ipv6 = if matches.has("no-tunnel-ipv6") {
        ""
    } else {
        &config.ipv6
    };
    let udp = Arc::new(UdpTunnel::with_transport_link(
        Arc::new(datagrams),
        ipv4,
        ipv6,
        Some(link),
        (!idle_timeout.is_zero()).then_some(idle_timeout),
    ));
    tokio::spawn(udp.clone().run());
    tokio::spawn(async move {
        while let Ok(Some(capsule)) = capsules.next_capsule().await {
            if capsule.kind == crate::capsule::ADDRESS_ASSIGN {
                log_info!("Tunnel address assignment received");
            }
        }
    });
    Ok(udp)
}

fn dns_servers(matches: &Matches) -> Result<Vec<SocketAddr>> {
    let raw = matches.all("dns");
    let raw: Vec<String> = if raw.is_empty() {
        vec![
            "9.9.9.9".to_string(),
            "149.112.112.112".to_string(),
            "2620:fe::fe".to_string(),
            "2620:fe::9".to_string(),
        ]
    } else {
        raw
    };
    raw.iter()
        .map(|server| {
            if let Ok(addr) = server.parse::<SocketAddr>() {
                return Ok(addr);
            }
            let ip: std::net::IpAddr = server
                .parse()
                .map_err(|_| format!("invalid DNS server: {server}"))?;
            Ok(SocketAddr::new(ip, 53))
        })
        .collect()
}

fn tunnel_specs() -> Vec<Spec> {
    vec![
        opt("connect-port", Some("P")),
        flag("ipv6", Some("6")),
        flag("no-tunnel-ipv4", Some("F")),
        flag("no-tunnel-ipv6", Some("S")),
        opt("sni-address", Some("s")),
        opt("keepalive-period", Some("k")),
        opt("mtu", Some("m")),
        opt("initial-packet-size", Some("i")),
        opt("reconnect-delay", Some("r")),
        flag("always-reconnect", None),
        flag("http2", None),
        flag("insecure", None),
        opt("interface-name", Some("n")),
        flag("persist", None),
        flag("no-iproute2", Some("I")),
        opt("on-connect", None),
        opt("on-disconnect", None),
    ]
}

async fn cmd_nativetun(args: &[String], config_path: &str) -> Result<()> {
    if !cfg!(target_os = "linux") && !cfg!(windows) {
        return Err("nativetun is only supported on Linux and Windows".into());
    }
    let matches = parse(args, &tunnel_specs())?;
    let config = load_config(config_path)?;
    let identity = identity(&config)?;
    let insecure = matches.has("insecure");
    let pin = pinned(&config, insecure)?;
    let connect_port = number::<u16>(&matches, "connect-port", 443)?;
    let http2 = matches.has("http2");
    let endpoint = if http2 {
        config.h2_endpoint(matches.has("ipv6"), connect_port)?
    } else {
        config.endpoint(matches.has("ipv6"), connect_port)?
    };
    let mtu = number::<usize>(&matches, "mtu", 1280)?;
    if !(576..=65_535).contains(&mtu) {
        return Err("MTU must be between 576 and 65535".into());
    }
    if mtu != 1280 {
        log_warn!("MTU is not the default 1280; packet loss may occur");
    }
    let mut device = tun::create(&TunOptions {
        name: matches.get("interface-name").unwrap_or("").to_string(),
        mtu,
        ipv4: if matches.has("no-tunnel-ipv4") {
            None
        } else {
            Some(config.ipv4.clone())
        },
        ipv6: if matches.has("no-tunnel-ipv6") {
            None
        } else {
            Some(config.ipv6.clone())
        },
        configure: !matches.has("no-iproute2"),
        persist: matches.has("persist"),
    })?;
    log_info!("Created TUN device: {}", device.name);
    let options = TunnelOptions {
        sni: matches
            .get("sni-address")
            .unwrap_or(CONNECT_SNI)
            .to_string(),
        endpoint,
        pinned_key: pin,
        keepalive: duration(&matches, "keepalive-period", Duration::from_secs(30))?,
        initial_packet_size: number::<u16>(&matches, "initial-packet-size", 0)?,
        http2,
        mtu,
        reconnect_delay: duration(&matches, "reconnect-delay", Duration::from_secs(1))?,
        always_reconnect: matches.has("always-reconnect"),
        on_connect: matches.get("on-connect").unwrap_or("").to_string(),
        on_disconnect: matches.get("on-disconnect").unwrap_or("").to_string(),
        hook_env: vec![
            ("CARP_MODE".to_string(), "nativetun".to_string()),
            ("CARP_IFACE".to_string(), device.name.clone()),
            ("CARP_IPV4".to_string(), config.ipv4.clone()),
            ("CARP_IPV6".to_string(), config.ipv6.clone()),
        ],
    };
    let tunnel = tunnel::maintain(&identity, &options, &mut device);
    log_info!("Tunnel established, you may now set up routing and DNS");
    tokio::select! {
        _ = tunnel => Ok(()),
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}

async fn cmd_portfw(args: &[String], config_path: &str) -> Result<()> {
    let mut specs = tunnel_specs();
    specs.push(opt("local-ports", Some("L")));
    specs.push(opt("remote-ports", Some("R")));
    specs.push(opt("dns", Some("d")));
    specs.push(opt("dns-timeout", Some("t")));
    specs.push(flag("dont-always-reconnect", None));
    let matches = parse(args, &specs)?;
    if matches.has("always-reconnect") && matches.has("dont-always-reconnect") {
        return Err("use either --always-reconnect or --dont-always-reconnect, not both".into());
    }
    let config = load_config(config_path)?;
    let identity = identity(&config)?;
    let pin = pinned(&config, matches.has("insecure"))?;
    let connect_port = number::<u16>(&matches, "connect-port", 443)?;
    let http2 = matches.has("http2");
    let endpoint = if http2 {
        config.h2_endpoint(matches.has("ipv6"), connect_port)?
    } else {
        config.endpoint(matches.has("ipv6"), connect_port)?
    };
    let mtu = number::<usize>(&matches, "mtu", 1280)?;
    if !(576..=65_535).contains(&mtu) {
        return Err("MTU must be between 576 and 65535".into());
    }
    if mtu != 1280 {
        log_warn!("MTU is not the default 1280; packet loss may occur");
    }
    let mut local_mappings = Vec::new();
    for raw in matches.all("local-ports") {
        local_mappings.push(portfw::parse_mapping(&raw)?);
    }
    let mut remote_mappings = Vec::new();
    for raw in matches.all("remote-ports") {
        remote_mappings.push(portfw::parse_mapping(&raw)?);
    }
    if local_mappings.is_empty() && remote_mappings.is_empty() {
        return Err("portfw requires at least one -L or -R mapping".into());
    }
    let hooks = ProxyHooks {
        on_connect: matches.get("on-connect").unwrap_or("").to_string(),
        on_disconnect: matches.get("on-disconnect").unwrap_or("").to_string(),
        env: vec![
            ("CARP_MODE".to_string(), "portfw".to_string()),
            ("CARP_IPV4".to_string(), config.ipv4.clone()),
            ("CARP_IPV6".to_string(), config.ipv6.clone()),
        ],
        scope: HookScope::Tunnel,
    };
    let ipv4 = if matches.has("no-tunnel-ipv4") {
        ""
    } else {
        &config.ipv4
    };
    let ipv6 = if matches.has("no-tunnel-ipv6") {
        ""
    } else {
        &config.ipv6
    };
    let link = Link {
        identity: identity.clone(),
        sni: matches
            .get("sni-address")
            .unwrap_or(CONNECT_SNI)
            .to_string(),
        pin: pin.clone(),
        endpoint,
        keepalive: duration(&matches, "keepalive-period", Duration::from_secs(30))?,
        initial_packet_size: number::<u16>(&matches, "initial-packet-size", 0)?,
        reconnect_delay: duration(&matches, "reconnect-delay", Duration::from_secs(1))?,
        http2,
    };
    let has_remote_forwarding = !remote_mappings.is_empty();
    let network = Network::start(
        link.clone(),
        ipv4,
        ipv6,
        mtu,
        remote_mappings,
        hooks,
        !matches.has("dont-always-reconnect"),
    )?;
    let client = TunnelClient::ip(network);
    let dns = if local_mappings.is_empty() {
        None
    } else {
        let udp = build_udp_tunnel(&config, &matches, link.clone()).await?;
        Some(Arc::new(crate::dns::InTunnelDns::with_udp(
            client.clone(),
            udp,
            dns_servers(&matches)?,
            duration(&matches, "dns-timeout", Duration::from_secs(2))?,
        )?))
    };
    for mapping in local_mappings {
        let client = client.clone();
        let dns = dns.clone();
        tokio::spawn(async move {
            if let Err(err) = portfw::start_local(client, dns, mapping).await {
                log_warn!("local forwarding stopped: {err}");
            }
        });
    }
    if has_remote_forwarding {
        let probe = client.clone();
        tokio::spawn(async move {
            match probe.dial("1.1.1.1:443").await {
                Ok(stream) => {
                    drop(stream);
                    log_info!("Remote forwarding tunnel probe completed");
                }
                Err(err) => log_warn!("Remote forwarding tunnel probe failed: {err}"),
            }
        });
    }
    tokio::signal::ctrl_c().await?;
    Ok(())
}

fn number<T: std::str::FromStr>(matches: &Matches, name: &str, default: T) -> Result<T> {
    match matches.get(name) {
        Some(value) => value
            .parse::<T>()
            .map_err(|_| format!("invalid value for --{name}: {value}").into()),
        None => Ok(default),
    }
}

fn duration(matches: &Matches, name: &str, default: Duration) -> Result<Duration> {
    let Some(value) = matches.get(name) else {
        return Ok(default);
    };
    parse_duration_value(value)
}

fn parse_duration_value(value: &str) -> Result<Duration> {
    if let Ok(seconds) = value.parse::<u64>() {
        return Ok(Duration::from_secs(seconds));
    }
    let (number, factor) = [("ms", 0.001), ("s", 1.0), ("m", 60.0), ("h", 3600.0)]
        .into_iter()
        .find_map(|(suffix, factor)| value.strip_suffix(suffix).map(|number| (number, factor)))
        .ok_or_else(|| format!("invalid duration: {value}"))?;
    let number = number
        .parse::<f64>()
        .map_err(|_| format!("invalid duration: {value}"))?;
    if !number.is_finite() || number < 0.0 {
        return Err(format!("invalid duration: {value}").into());
    }
    let seconds = number * factor;
    Duration::try_from_secs_f64(seconds).map_err(|_| format!("invalid duration: {value}").into())
}

fn formatted_timestamp(value: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(value)
        .map(|time| time.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|_| value.to_string())
}

fn print_help() {
    println!(
        "carp {} - Cloudflare WARP client over MASQUE",
        env!("CARGO_PKG_VERSION")
    );
    println!();
    println!("Usage: carp [-c CONFIG] <COMMAND> [OPTIONS]");
    println!();
    println!("Commands:");
    println!("  register    Register a new device and enroll a key");
    println!("  enroll      Re-enroll the device key");
    println!("  account     Show account info, devices, or manage the licence key");
    println!("  nativetun   Expose the tunnel as a native TUN device");
    println!("  socks       SOCKS5 proxy");
    println!("  l4-socks    SOCKS5 proxy over direct HTTP/3 CONNECT streams");
    println!("  http-proxy  HTTP proxy with CONNECT support");
    println!("  l4-http-proxy  HTTP proxy over direct HTTP/3 CONNECT streams");
    println!("  portfw      Forward ports to or from the tunnel");
    println!("  completion  Generate a shell completion script");
    println!("  version     Print version information");
    println!();
    println!("Global options:");
    println!("  -c, --config <PATH>  Config file (default: config.json)");
}

fn print_command_help(command: &str) {
    match command {
        "register" => {
            println!("Usage: carp register [OPTIONS]");
            println!();
            println!("  -n, --name <NAME>       Device name");
            println!("  -l, --locale <LOCALE>   Locale (default: en_US)");
            println!("  -m, --model <MODEL>     Device model (default: PC)");
            println!("      --jwt <TOKEN>       Zero Trust team token");
            println!("  -a, --accept-tos        Accept the service terms");
        }
        "enroll" => {
            println!("Usage: carp enroll [OPTIONS]");
            println!();
            println!("  -n, --name <NAME>  Rename the device");
            println!("  -r, --regen-key    Generate and enroll a new key");
        }
        "account" => {
            println!("Usage: carp account <info|devices|set|reset>");
            println!();
            println!("  info              Show account details");
            println!("  devices           List devices");
            println!("  set <LICENCE-KEY> Set the account licence key");
            println!("  reset             Remove the licence key");
        }
        "nativetun" => {
            println!("Usage: carp nativetun [OPTIONS]");
            println!();
            print_tunnel_options();
            println!("  -n, --interface-name <NAME>  TUN interface name");
            println!("  -I, --no-iproute2            Linux: do not configure the interface");
            println!("      --persist                Linux: keep the interface after exit");
        }
        "socks" | "http-proxy" | "l4-socks" | "l4-http-proxy" => {
            let default_port = if command.ends_with("socks") {
                "1080"
            } else {
                "8000"
            };
            println!("Usage: carp {command} [OPTIONS]");
            println!();
            println!("  -b, --bind <ADDR>        Listen address (default: 0.0.0.0)");
            println!("  -p, --port <PORT>        Listen port (default: {default_port})");
            println!("  -u, --username <USER>    Proxy username");
            println!("  -w, --password <PASS>    Proxy password");
            println!("  -d, --dns <SERVER>       DNS server; repeatable");
            println!("  -t, --dns-timeout <TIME> DNS timeout (default: 2s)");
            if command.starts_with("l4-") {
                println!(
                    "  -l, --local-dns          Resolve proxy targets on the host (default: true)"
                );
            } else {
                println!("  -l, --local-dns          Resolve proxy targets on the host");
            }
            println!("      --system-dns         With -l, use the OS resolver");
            if !command.starts_with("l4-") {
                print_tunnel_options();
                println!("      --udp-timeout <TIME> SOCKS UDP idle timeout (default: 60s)");
            } else {
                print_l4_tunnel_options();
            }
        }
        "portfw" => {
            println!("Usage: carp portfw (-L|-R [BIND:]PORT:HOST:PORT)... [OPTIONS]");
            println!();
            println!("  -L, --local-ports <MAP>  Local forwarding; repeatable");
            println!("  -R, --remote-ports <MAP> Listen on the tunnel and forward locally");
            println!("  -d, --dns <SERVER>       DNS server for -L target names; repeatable");
            println!("  -t, --dns-timeout <TIME> DNS timeout (default: 2s)");
            println!("      --dont-always-reconnect  Reconnect only when new activity arrives");
            print_tunnel_options();
        }
        "completion" => {
            println!("Usage: carp completion <bash|zsh|fish|powershell>");
        }
        "version" => println!("Usage: carp version"),
        _ => print_help(),
    }
}

fn cmd_completion(args: &[String]) -> Result<()> {
    let shell = args.first().map(String::as_str).unwrap_or("bash");
    let commands = "register enroll account version nativetun socks l4-socks http-proxy l4-http-proxy portfw completion help";
    match shell {
        "bash" => println!(
            "complete -W \"{commands}\" carp\ncomplete -W \"-c --config -h --help\" carp"
        ),
        "zsh" => println!("#compdef carp\n_arguments '1:command:({commands})'"),
        "fish" => println!("complete -c carp -f -a \"{commands}\""),
        "powershell" => println!(
            "Register-ArgumentCompleter -Native -CommandName carp -ScriptBlock {{ param($wordToComplete) \"{commands}\".Split(' ') | Where-Object {{ $_ -like \"$wordToComplete*\" }} }}"
        ),
        other => return Err(format!("unsupported shell for completion: {other}").into()),
    }
    Ok(())
}

fn print_tunnel_options() {
    print_tunnel_options_inner(true);
}

fn print_l4_tunnel_options() {
    println!("  -P, --connect-port <PORT>          MASQUE port (default: 443)");
    println!("  -6, --ipv6                         Use the IPv6 endpoint");
    println!("  -s, --sni-address <NAME>           TLS server name");
    println!("  -k, --keepalive-period <TIME>      QUIC keepalive (default: 30s)");
    println!("  -i, --initial-packet-size <BYTES>  Custom initial packet size");
    println!("      --insecure                     Disable endpoint pinning");
    println!("      --on-connect <PATH>            Hook after connect");
    println!("      --on-disconnect <PATH>         Hook after disconnect");
}

fn print_tunnel_options_inner(include_http2: bool) {
    println!("  -P, --connect-port <PORT>          MASQUE port (default: 443)");
    println!("  -6, --ipv6                         Use the IPv6 endpoint");
    println!("  -F, --no-tunnel-ipv4               Disable the tunnel IPv4 address");
    println!("  -S, --no-tunnel-ipv6               Disable the tunnel IPv6 address");
    println!("  -s, --sni-address <NAME>           TLS server name");
    println!("  -k, --keepalive-period <TIME>      QUIC keepalive (default: 30s)");
    println!("  -m, --mtu <BYTES>                  Tunnel MTU (default: 1280)");
    println!("  -i, --initial-packet-size <BYTES>  Custom initial packet size");
    println!("  -r, --reconnect-delay <TIME>       Reconnect delay (default: 1s)");
    println!("      --always-reconnect             Reconnect even while idle");
    if include_http2 {
        println!("      --http2                        Use TCP/HTTP/2 CONNECT-IP");
    }
    println!("      --insecure                     Disable endpoint pinning");
    println!("      --on-connect <PATH>            Hook after connect");
    println!("      --on-disconnect <PATH>         Hook after disconnect");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_duration_values_without_panicking_on_text() {
        assert_eq!(
            parse_duration_value("1.5s").unwrap(),
            Duration::from_millis(1500)
        );
        assert_eq!(
            parse_duration_value("250ms").unwrap(),
            Duration::from_millis(250)
        );
        assert!(parse_duration_value("\u{4e2d}").is_err());
    }

    #[test]
    fn formats_rfc3339_timestamps() {
        assert_eq!(
            formatted_timestamp("2026-01-02T03:04:05.123+08:00"),
            "2026-01-02 03:04:05"
        );
        assert_eq!(formatted_timestamp("not-a-time"), "not-a-time");
    }

    #[test]
    fn parses_grouped_and_attached_short_options() {
        let matches = parse(
            &["-6l".to_string(), "-p8080".to_string()],
            &proxy_specs(true),
        )
        .unwrap();
        assert!(matches.has("ipv6"));
        assert!(matches.has("local-dns"));
        assert_eq!(matches.get("port"), Some("8080"));
    }

    #[test]
    fn boolean_false_values_override_the_option() {
        let matches = parse(
            &[
                "-l=true".to_string(),
                "--local-dns=false".to_string(),
                "--ipv6=false".to_string(),
            ],
            &proxy_specs(true),
        )
        .unwrap();
        assert!(!matches.has("local-dns"));
        assert!(!matches.has("ipv6"));
        assert_eq!(matches.get_bool("local-dns"), Some(false));
    }

    #[test]
    fn enrollment_preserves_custom_h2_endpoints() {
        let mut config = Config {
            endpoint_h2_v4: "192.0.2.1".to_string(),
            endpoint_h2_v6: "2001:db8::1".to_string(),
            access_token: "token".to_string(),
            ..Config::default()
        };
        let identity = Identity::generate().unwrap();
        let updated = cloudflare::AccountData {
            id: "device".to_string(),
            token: String::new(),
            config: cloudflare::DeviceConfig {
                peers: vec![cloudflare::Peer {
                    public_key: "pinned".to_string(),
                    endpoint: cloudflare::PeerEndpoint {
                        v4: "162.159.198.1:0".to_string(),
                        v6: "[2606:4700::1]:0".to_string(),
                        ..Default::default()
                    },
                }],
                interface: cloudflare::Interface {
                    addresses: cloudflare::Addresses {
                        v4: "100.96.0.3".to_string(),
                        v6: "2606:4700::3".to_string(),
                    },
                },
            },
        };
        let path = std::env::temp_dir().join(format!(
            "carp-enrollment-preserves-h2-{}.json",
            std::process::id()
        ));
        save_enrollment(&mut config, path.to_str().unwrap(), &identity, &updated).unwrap();
        let loaded = Config::load(&path).unwrap();
        assert_eq!(loaded.endpoint_h2_v4, "192.0.2.1");
        assert_eq!(loaded.endpoint_h2_v6, "2001:db8::1");
        assert_eq!(loaded.access_token, "token");
        assert_eq!(loaded.id, "device");
        let _ = std::fs::remove_file(path);
    }
}
