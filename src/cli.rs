use crate::cloudflare::{self, CONNECT_SNI, L4_CONNECT_SNI};
use crate::config::Config;
use crate::keys::{self, Identity};
use crate::masque::{HookScope, Proxy, ProxyHooks, TransportHealth};
use crate::tcp::{Network, TunnelClient};
use crate::tun::{self, TunOptions};
use crate::tunnel::{self, TunnelOptions};
use crate::udp::{Link, UdpTunnel};
use crate::{http_proxy, portfw, socks5};
use crate::{log_info, log_warn, Result};
use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use std::process::{Command, Stdio};

const DEFAULT_SOCKS_SNI: &str = "mp.weixin.qq.com";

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
    let (globals, rest) = extract_globals(&raw)?;
    crate::logging::set_verbose(globals.verbose);
    if let Some(path) = std::env::var_os("CARP_DAEMON_LOG_FILE") {
        crate::logging::init_rolling_file(Path::new(&path))?;
    }
    let (command, args) = command_and_args(&rest);
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        print_command_help(command);
        return Ok(());
    }
    if globals.daemon {
        if !matches!(
            command,
            "socks" | "l4-socks" | "http-proxy" | "l4-http-proxy" | "portfw" | "nativetun"
        ) {
            return Err(format!("--daemon is not supported for the {command} command").into());
        }
        return daemonize(&globals, &rest);
    }
    if globals.log_file.is_some() {
        return Err("--log-file requires --daemon".into());
    }
    let config_path = globals.config_path.as_str();
    match command {
        "register" => cmd_register(args, config_path).await,
        "enroll" => cmd_enroll(args, config_path).await,
        "account" => cmd_account(args, config_path).await,
        "version" | "--version" | "-v" => {
            println!("carp version: {}", env!("CARGO_PKG_VERSION"));
            println!("Commit: {}", option_env!("CARP_COMMIT").unwrap_or("none"));
            println!(
                "Build Date: {}",
                option_env!("CARP_BUILD_DATE").unwrap_or("unknown")
            );
            Ok(())
        }
        "nativetun" => cmd_nativetun(args, config_path).await,
        "socks" => cmd_proxy(args, config_path, ProxyMode::Socks, true).await,
        "l4-socks" => cmd_proxy(args, config_path, ProxyMode::Socks, false).await,
        "http-proxy" => cmd_proxy(args, config_path, ProxyMode::Http, true).await,
        "l4-http-proxy" => cmd_proxy(args, config_path, ProxyMode::Http, false).await,
        "portfw" => cmd_portfw(args, config_path).await,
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

fn command_and_args(rest: &[String]) -> (&str, &[String]) {
    match rest.first() {
        None => ("socks", rest),
        Some(command)
            if command.starts_with('-')
                && !matches!(command.as_str(), "--help" | "-h" | "--version" | "-v") =>
        {
            ("socks", rest)
        }
        Some(command) => (command.as_str(), &rest[1..]),
    }
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn default_carp_dir() -> PathBuf {
    home_dir()
        .map(|home| home.join(".carp"))
        .unwrap_or_else(|| PathBuf::from(".carp"))
}

fn default_config_path() -> String {
    default_carp_dir()
        .join("config.json")
        .to_string_lossy()
        .into_owned()
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    let existed = path.exists();
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

struct Globals {
    config_path: String,
    config_explicit: bool,
    verbose: bool,
    daemon: bool,
    log_file: Option<String>,
}

fn extract_globals(args: &[String]) -> Result<(Globals, Vec<String>)> {
    let mut globals = Globals {
        config_path: default_config_path(),
        config_explicit: false,
        verbose: false,
        daemon: false,
        log_file: None,
    };
    let mut rest = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "-c" || arg == "--config" {
            index += 1;
            globals.config_path = args.get(index).cloned().ok_or("--config requires a path")?;
            globals.config_explicit = true;
        } else if let Some(value) = arg.strip_prefix("--config=") {
            globals.config_path = value.to_string();
            globals.config_explicit = true;
        } else if let Some(value) = arg.strip_prefix("-c").filter(|value| !value.is_empty()) {
            globals.config_path = value.to_string();
            globals.config_explicit = true;
        } else if arg == "--verbose" {
            globals.verbose = true;
        } else if let Some(value) = arg.strip_prefix("--verbose=") {
            globals.verbose = match value {
                "true" => true,
                "false" => false,
                _ => return Err(format!("invalid boolean value for --verbose: {value}").into()),
            };
        } else if arg == "--daemon" {
            globals.daemon = true;
        } else if let Some(value) = arg.strip_prefix("--daemon=") {
            globals.daemon = match value {
                "true" => true,
                "false" => false,
                _ => return Err(format!("invalid boolean value for --daemon: {value}").into()),
            };
        } else if arg == "--log-file" {
            index += 1;
            globals.log_file = Some(
                args.get(index)
                    .cloned()
                    .ok_or("--log-file requires a path")?,
            );
        } else if let Some(value) = arg.strip_prefix("--log-file=") {
            globals.log_file = Some(value.to_string());
        } else {
            rest.push(arg.clone());
        }
        index += 1;
    }
    Ok((globals, rest))
}

fn daemon_command_args(globals: &Globals, rest: &[String]) -> Vec<String> {
    let mut args = Vec::new();
    if globals.config_explicit {
        args.push("--config".to_string());
        args.push(globals.config_path.clone());
    }
    if globals.verbose {
        args.push("--verbose".to_string());
    }
    args.extend(rest.iter().cloned());
    args
}

#[cfg(unix)]
fn daemonize(globals: &Globals, rest: &[String]) -> Result<()> {
    use std::os::unix::process::CommandExt;

    let state_dir = default_carp_dir();
    ensure_private_dir(&state_dir)?;
    let pid_path = state_dir.join("carp.pid");
    let log_path = globals
        .log_file
        .as_ref()
        .map(PathBuf::from)
        .unwrap_or_else(|| state_dir.join("carp.log"));
    if let Some(parent) = log_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        ensure_private_dir(parent)?;
    }
    if let Some(pid) = read_pid_file(&pid_path)? {
        if process_alive(pid) {
            return Err(format!(
                "carp daemon already running (pid {pid}, pid file {})",
                pid_path.display()
            )
            .into());
        }
        let _ = std::fs::remove_file(&pid_path);
    }

    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(daemon_command_args(globals, rest))
        .env("CARP_DAEMON_CHILD", "1")
        .env("CARP_DAEMON_PID_FILE", &pid_path)
        .env("CARP_DAEMON_LOG_FILE", &log_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .map_err(|err| format!("failed to start carp daemon: {err}"))?;
    let pid = child.id();
    if let Err(err) = std::fs::write(&pid_path, format!("{pid}\n")) {
        let _ = child.kill();
        return Err(format!("failed to write pid file {}: {err}", pid_path.display()).into());
    }
    std::thread::sleep(Duration::from_millis(200));
    if let Some(status) = child.try_wait()? {
        let _ = std::fs::remove_file(&pid_path);
        return Err(format!(
            "carp daemon exited immediately with {status}; see {}",
            log_path.display()
        )
        .into());
    }
    log_info!(
        "carp daemon started pid={pid} pid_file={} log={}",
        pid_path.display(),
        log_path.display()
    );
    Ok(())
}

#[cfg(not(unix))]
fn daemonize(_globals: &Globals, _rest: &[String]) -> Result<()> {
    Err("--daemon is only supported on Unix; use a system service manager".into())
}

#[cfg(unix)]
fn read_pid_file(path: &Path) -> Result<Option<u32>> {
    let contents = match std::fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("failed to read pid file {}: {err}", path.display()).into()),
    };
    Ok(contents.trim().parse::<u32>().ok())
}

#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    if pid <= 0 {
        return false;
    }
    let result = unsafe { libc::kill(pid, 0) };
    result == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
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
        opt("doh", None),
        flag("no-doh", None),
        flag("ipv6", Some("6")),
        opt("sni-address", Some("s")),
        opt("keepalive-period", Some("k")),
        opt("initial-packet-size", Some("i")),
        flag("insecure", None),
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
            flag("hybrid", None),
            opt("l4-sni-address", None),
            opt("hybrid-timeout", None),
        ]);
    }
    specs
}

enum ProxyMode {
    Socks,
    Http,
}

struct ProxyDefaults {
    bind: &'static str,
    port: &'static str,
    http2: bool,
    doh: bool,
    sni: &'static str,
}

fn proxy_defaults(mode: &ProxyMode, full_stack: bool) -> ProxyDefaults {
    match (mode, full_stack) {
        (ProxyMode::Socks, true) => ProxyDefaults {
            bind: "127.0.0.1",
            port: "3333",
            http2: true,
            doh: true,
            sni: DEFAULT_SOCKS_SNI,
        },
        (ProxyMode::Socks, false) => ProxyDefaults {
            bind: "127.0.0.1",
            port: "1080",
            http2: false,
            doh: false,
            sni: L4_CONNECT_SNI,
        },
        (ProxyMode::Http, true) => ProxyDefaults {
            bind: "127.0.0.1",
            port: "8000",
            http2: false,
            doh: false,
            sni: CONNECT_SNI,
        },
        (ProxyMode::Http, false) => ProxyDefaults {
            bind: "127.0.0.1",
            port: "8000",
            http2: false,
            doh: false,
            sni: L4_CONNECT_SNI,
        },
    }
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
    let defaults = proxy_defaults(&mode, full_stack);
    let config = load_config(config_path)?;
    let identity = identity(&config)?;
    let insecure = matches.has("insecure");
    let pin = pinned(&config, insecure)?;
    let connect_port = number::<u16>(&matches, "connect-port", 443)?;
    let ipv6 = matches.has("ipv6");
    let http2 = matches.get_bool("http2").unwrap_or(defaults.http2);
    if http2 && !full_stack {
        return Err("--http2 applies to the full socks and http-proxy modes".into());
    }
    let (endpoint_candidates, fallback_endpoints) = if full_stack {
        (
            config.endpoint_candidates(ipv6, connect_port, http2),
            config.endpoint_candidates(ipv6, connect_port, !http2),
        )
    } else {
        (vec![config.endpoint(ipv6, connect_port)?], Vec::new())
    };
    let endpoint = *endpoint_candidates
        .first()
        .ok_or("no MASQUE endpoint configured")?;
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
    let use_doh = doh_enabled(&matches, defaults.doh)?;
    let doh_endpoints = doh_endpoints(&matches)?;
    let servers = dns_servers(&matches)?;
    let dns_timeout_default = if use_doh {
        Duration::from_secs(5)
    } else {
        Duration::from_secs(2)
    };
    let dns_timeout = duration(&matches, "dns-timeout", dns_timeout_default)?;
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
    let sni = matches
        .get("sni-address")
        .unwrap_or(defaults.sni)
        .to_string();
    let hybrid = full_stack && matches.has("hybrid");
    let hybrid_timeout = duration(&matches, "hybrid-timeout", Duration::from_secs(2))?;
    if hybrid && hybrid_timeout.is_zero() {
        return Err("--hybrid-timeout must be greater than zero".into());
    }
    let l4_sni = matches
        .get("l4-sni-address")
        .unwrap_or(L4_CONNECT_SNI)
        .to_string();
    let link = Link {
        identity: identity.clone(),
        sni: sni.clone(),
        pin: pin.clone(),
        endpoint,
        endpoints: endpoint_candidates,
        fallback_endpoints,
        transport_health: Arc::new(TransportHealth::default()),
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
        if hybrid {
            let l4_endpoint = config.endpoint(ipv6, connect_port)?;
            let proxy = Proxy::lazy(
                &identity,
                l4_endpoint,
                pin.clone(),
                keepalive,
                initial,
                ProxyHooks::default(),
                &l4_sni,
            );
            TunnelClient::hybrid(proxy, network, hybrid_timeout)
        } else {
            TunnelClient::ip(network)
        }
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
    let udp_tunnel = if full_stack && socks_mode {
        Some(build_udp_tunnel(&config, &matches, link.clone()).await?)
    } else {
        None
    };
    let dns = build_dns_resolver(client.clone(), use_doh, doh_endpoints, servers, dns_timeout)?;
    let udp = socks_mode.then_some(udp_tunnel).flatten();
    let bind = matches.get("bind").unwrap_or(defaults.bind);
    let port = matches.get("port").unwrap_or(defaults.port);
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
                        dns: Some(dns.clone()),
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
                        dns: Some(dns),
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
    let idle_timeout = duration(matches, "udp-timeout", Duration::from_secs(60))?;
    let idle_timeout = (!idle_timeout.is_zero()).then_some(idle_timeout);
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
    let tunnel = link.dial().await;
    let udp = match tunnel {
        Ok(tunnel) => {
            let (datagrams, mut capsules) = tunnel.split();
            tokio::spawn(async move {
                while let Ok(Some(capsule)) = capsules.next_capsule().await {
                    if capsule.kind == crate::capsule::ADDRESS_ASSIGN {
                        log_info!("Tunnel address assignment received");
                    }
                }
            });
            Arc::new(UdpTunnel::with_transport_link(
                Arc::new(datagrams),
                ipv4,
                ipv6,
                Some(link),
                idle_timeout,
            ))
        }
        Err(err) => {
            log_warn!("UDP tunnel initial connect failed: {err}; retrying in background");
            Arc::new(UdpTunnel::retrying(ipv4, ipv6, link, idle_timeout))
        }
    };
    tokio::spawn(udp.clone().run());
    Ok(udp)
}

fn doh_endpoints(matches: &Matches) -> Result<Vec<crate::dns::DohEndpoint>> {
    let raw = matches.all("doh");
    if raw.is_empty() {
        return Ok(crate::dns::default_doh_endpoints());
    }
    raw.iter()
        .map(|url| crate::dns::DohEndpoint::parse(url))
        .collect()
}

fn doh_enabled(matches: &Matches, default: bool) -> Result<bool> {
    let urls = matches.all("doh");
    let no_doh = matches.has("no-doh");
    if no_doh && !urls.is_empty() {
        return Err("use either --doh or --no-doh, not both".into());
    }
    Ok(if no_doh {
        false
    } else if urls.is_empty() {
        default
    } else {
        true
    })
}

fn build_dns_resolver(
    client: Arc<TunnelClient>,
    use_doh: bool,
    doh_endpoints: Vec<crate::dns::DohEndpoint>,
    servers: Vec<SocketAddr>,
    timeout: Duration,
) -> Result<Arc<crate::dns::Resolver>> {
    let fallback = Arc::new(crate::dns::InTunnelDns::new(
        client.clone(),
        servers,
        timeout,
    )?);
    if use_doh {
        let resolver = crate::dns::DohDns::with_endpoints(client, timeout, doh_endpoints)?
            .with_fallback(fallback);
        Ok(Arc::new(crate::dns::Resolver::Https(Arc::new(resolver))))
    } else {
        Ok(Arc::new(crate::dns::Resolver::Tunnel(fallback)))
    }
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
    let endpoint_candidates = config.endpoint_candidates(matches.has("ipv6"), connect_port, http2);
    let fallback_endpoints = config.endpoint_candidates(matches.has("ipv6"), connect_port, !http2);
    let endpoint = *endpoint_candidates
        .first()
        .ok_or("no MASQUE endpoint configured")?;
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
        endpoints: endpoint_candidates,
        fallback_endpoints,
        transport_health: Arc::new(TransportHealth::default()),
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
    specs.push(opt("doh", None));
    specs.push(flag("no-doh", None));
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
    let endpoint_candidates = config.endpoint_candidates(matches.has("ipv6"), connect_port, http2);
    let fallback_endpoints = config.endpoint_candidates(matches.has("ipv6"), connect_port, !http2);
    let endpoint = *endpoint_candidates
        .first()
        .ok_or("no MASQUE endpoint configured")?;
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
        endpoints: endpoint_candidates,
        fallback_endpoints,
        transport_health: Arc::new(TransportHealth::default()),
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
    let use_doh = doh_enabled(&matches, false)?;
    let doh_endpoints = doh_endpoints(&matches)?;
    let dns_timeout_default = if use_doh {
        Duration::from_secs(5)
    } else {
        Duration::from_secs(2)
    };
    let dns_timeout = duration(&matches, "dns-timeout", dns_timeout_default)?;
    let dns = if local_mappings.is_empty() {
        None
    } else {
        Some(build_dns_resolver(
            client.clone(),
            use_doh,
            doh_endpoints,
            dns_servers(&matches)?,
            dns_timeout,
        )?)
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
    println!("Usage: carp [-c CONFIG] [--verbose] [COMMAND] [OPTIONS]");
    println!("       With no command, runs `socks`.");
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
    println!(
        "  -c, --config <PATH>  Config file (default: {})",
        default_config_path()
    );
    println!("      --verbose        Print DNS queries and answer records");
    println!("      --daemon         Run in the background (Unix; PID in ~/.carp/carp.pid)");
    println!("      --log-file <PATH>  Daemon log (default: ~/.carp/carp.log; 20 MiB x 5 files)");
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
            print_tunnel_options(false, CONNECT_SNI);
            println!("  -n, --interface-name <NAME>  TUN interface name");
            println!("  -I, --no-iproute2            Linux: do not configure the interface");
            println!("      --persist                Linux: keep the interface after exit");
        }
        "socks" | "http-proxy" | "l4-socks" | "l4-http-proxy" => {
            let full_socks = command == "socks";
            let default_port = if full_socks {
                "3333"
            } else if command.ends_with("socks") {
                "1080"
            } else {
                "8000"
            };
            println!("Usage: carp {command} [OPTIONS]");
            println!();
            println!("  -b, --bind <ADDR>        Listen address (default: 127.0.0.1)");
            println!("  -p, --port <PORT>        Listen port (default: {default_port})");
            println!("  -u, --username <USER>    Proxy username");
            println!("  -w, --password <PASS>    Proxy password");
            println!("  -d, --dns <SERVER>       DNS server over tunnel TCP; repeatable");
            println!("  -t, --dns-timeout <TIME> DNS timeout (default: 2s, 5s with --doh)");
            if full_socks {
                println!(
                    "      --doh <URL>          DoH URL over tunnel TCP; repeatable (default: Cloudflare)"
                );
            } else {
                println!("      --doh <URL>          DoH URL over tunnel TCP; repeatable");
            }
            println!("      --no-doh             Use plain DNS over tunnel TCP");
            if !command.starts_with("l4-") {
                if full_socks {
                    print_tunnel_options(true, DEFAULT_SOCKS_SNI);
                } else {
                    print_tunnel_options(false, CONNECT_SNI);
                }
                if command == "socks" || command == "http-proxy" {
                    println!(
                        "      --hybrid                    Prefer L4 CONNECT for TCP and fall back to CONNECT-IP"
                    );
                    println!(
                        "      --l4-sni-address <NAME>     L4 CONNECT TLS server name (default: {L4_CONNECT_SNI})"
                    );
                    println!(
                        "      --hybrid-timeout <TIME>     L4 attempt timeout before fallback (default: 2s)"
                    );
                }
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
            println!(
                "  -d, --dns <SERVER>       DNS server for -L target names over tunnel TCP; repeatable"
            );
            println!("  -t, --dns-timeout <TIME> DNS timeout (default: 2s, 5s with --doh)");
            println!("      --doh <URL>          DoH URL over tunnel TCP; repeatable");
            println!("      --no-doh             Use plain DNS over tunnel TCP");
            println!("      --dont-always-reconnect  Reconnect only when new activity arrives");
            print_tunnel_options(false, CONNECT_SNI);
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
            "complete -W \"{commands}\" carp\ncomplete -W \"-c --config -h --help --verbose\" carp"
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

fn print_tunnel_options(http2_default: bool, sni_default: &str) {
    println!("  -P, --connect-port <PORT>          MASQUE port (default: 443; 500 is also raced)");
    println!("  -6, --ipv6                         Prefer the IPv6 endpoint");
    println!("  -F, --no-tunnel-ipv4               Disable the tunnel IPv4 address");
    println!("  -S, --no-tunnel-ipv6               Disable the tunnel IPv6 address");
    println!("  -s, --sni-address <NAME>           TLS server name (default: {sni_default})");
    println!("  -k, --keepalive-period <TIME>      QUIC keepalive (default: 30s)");
    println!("  -m, --mtu <BYTES>                  Tunnel MTU (default: 1280)");
    println!("  -i, --initial-packet-size <BYTES>  Custom initial packet size");
    println!("  -r, --reconnect-delay <TIME>       Reconnect delay (default: 1s)");
    println!("      --always-reconnect             Reconnect even while idle");
    let http2_note = if http2_default {
        " (default: on; --http2=false disables)"
    } else {
        ""
    };
    println!("      --http2                        Use TCP/HTTP/2 CONNECT-IP{http2_note}");
    println!("      --insecure                     Disable endpoint pinning");
    println!("      --on-connect <PATH>            Hook after connect");
    println!("      --on-disconnect <PATH>         Hook after disconnect");
}

fn print_l4_tunnel_options() {
    println!("  -P, --connect-port <PORT>          MASQUE port (default: 443)");
    println!("  -6, --ipv6                         Use the IPv6 endpoint");
    println!("  -s, --sni-address <NAME>           TLS server name (default: {L4_CONNECT_SNI})");
    println!("  -k, --keepalive-period <TIME>      QUIC keepalive (default: 30s)");
    println!("  -i, --initial-packet-size <BYTES>  Custom initial packet size");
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
            &["-6F".to_string(), "-p8080".to_string()],
            &proxy_specs(true),
        )
        .unwrap();
        assert!(matches.has("ipv6"));
        assert!(matches.has("no-tunnel-ipv4"));
        assert_eq!(matches.get("port"), Some("8080"));
    }

    #[test]
    fn defaults_to_socks_without_a_command() {
        let empty: Vec<String> = Vec::new();
        let (command, args) = command_and_args(&empty);
        assert_eq!(command, "socks");
        assert!(args.is_empty());

        let options = vec!["--port".to_string(), "20000".to_string()];
        let (command, args) = command_and_args(&options);
        assert_eq!(command, "socks");
        assert_eq!(args, options.as_slice());
    }

    #[test]
    fn explicit_commands_are_preserved() {
        let args = vec!["http-proxy".to_string(), "--port".to_string()];
        let (command, args) = command_and_args(&args);
        assert_eq!(command, "http-proxy");
        assert_eq!(args, &["--port".to_string()][..]);
    }

    #[test]
    fn extracts_global_verbose_option() {
        let args = vec![
            "--config".to_string(),
            "custom.json".to_string(),
            "socks".to_string(),
            "--verbose".to_string(),
            "--port".to_string(),
            "20000".to_string(),
        ];
        let (globals, rest) = extract_globals(&args).unwrap();
        assert_eq!(globals.config_path, "custom.json");
        assert!(globals.config_explicit);
        assert!(globals.verbose);
        assert_eq!(
            rest,
            &[
                "socks".to_string(),
                "--port".to_string(),
                "20000".to_string()
            ][..]
        );

        let (globals, _) = extract_globals(&["--verbose=false".to_string()]).unwrap();
        assert!(!globals.verbose);
        assert!(extract_globals(&["--verbose=invalid".to_string()]).is_err());
    }

    #[test]
    fn default_config_lives_under_the_carp_home() {
        assert!(Path::new(&default_config_path()).ends_with(Path::new(".carp").join("config.json")));
    }

    #[test]
    fn extracts_daemon_options() {
        let args = vec![
            "--daemon".to_string(),
            "--log-file=run/carp.log".to_string(),
            "socks".to_string(),
            "--port".to_string(),
            "20000".to_string(),
        ];
        let (globals, rest) = extract_globals(&args).unwrap();
        assert!(globals.daemon);
        assert_eq!(globals.log_file.as_deref(), Some("run/carp.log"));
        assert_eq!(
            rest,
            &[
                "socks".to_string(),
                "--port".to_string(),
                "20000".to_string()
            ][..]
        );

        let (globals, _) = extract_globals(&["--daemon=false".to_string()]).unwrap();
        assert!(!globals.daemon);
        assert!(extract_globals(&["--daemon=invalid".to_string()]).is_err());
        assert!(extract_globals(&["--log-file".to_string()]).is_err());
    }

    #[test]
    fn daemon_reexec_args_preserve_globals_and_command() {
        let globals = Globals {
            config_path: "custom.json".to_string(),
            config_explicit: true,
            verbose: true,
            daemon: true,
            log_file: None,
        };
        let rest = vec![
            "socks".to_string(),
            "--doh".to_string(),
            "https://1.1.1.1/dns-query".to_string(),
        ];
        assert_eq!(
            daemon_command_args(&globals, &rest),
            vec![
                "--config".to_string(),
                "custom.json".to_string(),
                "--verbose".to_string(),
                "socks".to_string(),
                "--doh".to_string(),
                "https://1.1.1.1/dns-query".to_string()
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn daemon_pid_helpers_detect_live_and_missing_pids() {
        assert!(process_alive(std::process::id()));
        assert!(!process_alive(0));

        let path = std::env::temp_dir().join(format!(
            "carp-daemon-pid-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, format!("{}\n", std::process::id())).unwrap();
        assert_eq!(read_pid_file(&path).unwrap(), Some(std::process::id()));
        std::fs::remove_file(&path).unwrap();
        assert_eq!(read_pid_file(&path).unwrap(), None);
    }

    #[test]
    fn parses_repeatable_doh_urls() {
        let args = vec![
            "--doh".to_string(),
            "https://1.1.1.1/dns-query".to_string(),
            "--doh".to_string(),
            "https://9.9.9.9/dns-query".to_string(),
        ];
        for full_stack in [true, false] {
            let matches = parse(&args, &proxy_specs(full_stack)).unwrap();
            assert_eq!(
                matches.all("doh"),
                vec![
                    "https://1.1.1.1/dns-query".to_string(),
                    "https://9.9.9.9/dns-query".to_string()
                ]
            );
        }
        assert!(parse(&["--doh".to_string()], &proxy_specs(true)).is_err());
    }

    #[test]
    fn dns_servers_do_not_disable_default_doh() {
        let matches = parse(
            &["--dns".to_string(), "9.9.9.9".to_string()],
            &proxy_specs(true),
        )
        .unwrap();
        assert!(doh_enabled(&matches, true).unwrap());

        let matches = parse(&["--no-doh".to_string()], &proxy_specs(true)).unwrap();
        assert!(!doh_enabled(&matches, true).unwrap());

        let matches = parse(
            &[
                "--no-doh".to_string(),
                "--doh".to_string(),
                "https://1.1.1.1/dns-query".to_string(),
            ],
            &proxy_specs(true),
        )
        .unwrap();
        assert!(doh_enabled(&matches, true).is_err());
    }

    #[test]
    fn boolean_false_values_override_the_option() {
        let matches = parse(
            &["--ipv6=false".to_string(), "--http2=false".to_string()],
            &proxy_specs(true),
        )
        .unwrap();
        assert!(!matches.has("ipv6"));
        assert_eq!(matches.get_bool("http2"), Some(false));

        let matches = parse(&["--no-doh".to_string()], &proxy_specs(true)).unwrap();
        assert!(matches.has("no-doh"));
    }

    #[test]
    fn socks_defaults_to_http2_and_doh() {
        let defaults = proxy_defaults(&ProxyMode::Socks, true);
        assert_eq!(defaults.bind, "127.0.0.1");
        assert_eq!(defaults.port, "3333");
        assert!(defaults.http2);
        assert!(defaults.doh);
        assert_eq!(defaults.sni, "mp.weixin.qq.com");
    }

    #[test]
    fn other_proxy_modes_keep_their_existing_transports() {
        let l4 = proxy_defaults(&ProxyMode::Socks, false);
        assert_eq!(l4.bind, "127.0.0.1");
        assert_eq!(l4.port, "1080");
        assert!(!l4.http2);
        assert!(!l4.doh);

        let http = proxy_defaults(&ProxyMode::Http, true);
        assert_eq!(http.bind, "127.0.0.1");
        assert_eq!(http.port, "8000");
        assert!(!http.http2);
        assert!(!http.doh);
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
