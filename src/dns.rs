use crate::tcp::{TunnelClient, TunnelStream};
use crate::Result;
use futures_util::{stream::FuturesUnordered, StreamExt};
use rustls::pki_types::ServerName;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{oneshot, Semaphore};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

fn format_servers(servers: &[SocketAddr]) -> String {
    servers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn log_dns_addresses(name: &str, source: &str, addresses: &[IpAddr], ttl: Option<u32>) {
    if addresses.is_empty() {
        crate::log_verbose!("DNS answer name={name} via={source} records=none");
        return;
    }
    for address in addresses {
        let record = if address.is_ipv4() { "A" } else { "AAAA" };
        match ttl {
            Some(ttl) => {
                crate::log_verbose!(
                    "DNS answer name={name} via={source} record={record} value={address} ttl={ttl}"
                );
            }
            None => {
                crate::log_verbose!(
                    "DNS answer name={name} via={source} record={record} value={address}"
                );
            }
        }
    }
}

fn log_dns_answer(name: &str, source: &str, answer: &DnsAnswer) {
    if answer.is_negative() {
        crate::log_verbose!("DNS answer name={name} via={source} status=NXDOMAIN");
    } else {
        log_dns_addresses(name, source, &answer.addresses, answer.ttl);
    }
}

async fn collect_family_answers<F>(mut pending: FuturesUnordered<F>) -> (Vec<IpAddr>, Vec<String>)
where
    F: Future<Output = Result<Vec<IpAddr>>>,
{
    let mut addresses = Vec::new();
    let mut errors = Vec::new();
    let mut grace_deadline = None;
    loop {
        if pending.is_empty() {
            break;
        }
        let outcome = if let Some(grace) = grace_deadline {
            match tokio::time::timeout_at(grace, pending.next()).await {
                Ok(outcome) => outcome,
                Err(_) => break,
            }
        } else {
            pending.next().await
        };
        let Some(outcome) = outcome else {
            break;
        };
        match outcome {
            Ok(family) if !family.is_empty() => {
                for address in family {
                    if !addresses.contains(&address) {
                        addresses.push(address);
                    }
                }
                grace_deadline
                    .get_or_insert_with(|| tokio::time::Instant::now() + DNS_FAMILY_GRACE);
            }
            Ok(_) => {}
            Err(err) => errors.push(err.to_string()),
        }
    }
    (addresses, errors)
}

async fn collect_doh_answers<F>(
    mut pending: FuturesUnordered<F>,
    deadline: tokio::time::Instant,
) -> (DnsAnswer, Vec<String>)
where
    F: Future<Output = Result<DnsAnswer>>,
{
    let mut answer = DnsAnswer::default();
    let mut errors = Vec::new();
    let mut grace_deadline = None;
    loop {
        if pending.is_empty() {
            break;
        }
        let wait_until =
            grace_deadline.map_or(deadline, |grace: tokio::time::Instant| grace.min(deadline));
        let outcome = match tokio::time::timeout_at(wait_until, pending.next()).await {
            Ok(outcome) => outcome,
            Err(_) => break,
        };
        let Some(outcome) = outcome else {
            break;
        };
        match outcome {
            Ok(family) if !family.addresses.is_empty() => {
                answer.merge(family);
                grace_deadline.get_or_insert_with(|| {
                    (tokio::time::Instant::now() + DNS_FAMILY_GRACE).min(deadline)
                });
            }
            Ok(_) => {}
            Err(err) => errors.push(err.to_string()),
        }
    }
    (answer, errors)
}

pub struct InTunnelDns {
    client: Arc<TunnelClient>,
    servers: Vec<SocketAddr>,
    timeout: Duration,
    tls: Arc<rustls::ClientConfig>,
    force_tls: bool,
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
        }
    }

    pub async fn resolve(&self, name: &str) -> Result<Vec<IpAddr>> {
        let source = format!("in-tunnel[{}]", format_servers(&self.servers));
        crate::log_verbose!("DNS query name={name} type=A+AAAA via={source}");
        let mut last_error = String::from("no DNS servers configured");
        let mut pending = FuturesUnordered::new();
        for server in &self.servers {
            let id4 = random_id();
            let id6 = random_id();
            let query4 = build_query(name, 1, id4);
            let query6 = build_query(name, 28, id6);
            let server = *server;
            pending.push(async move {
                let family = FuturesUnordered::new();
                family.push(self.query_in_tunnel_server(server, &query4));
                family.push(self.query_in_tunnel_server(server, &query6));
                let (answers, errors) = collect_family_answers(family).await;
                (server, answers, errors)
            });
        }
        while let Some((server, answers, errors)) = pending.next().await {
            if !answers.is_empty() {
                log_dns_addresses(name, &format!("in-tunnel/{server}"), &answers, None);
                return Ok(answers);
            }
            if !errors.is_empty() {
                last_error = format!("{server}: {}", errors.join("; "));
            }
        }
        crate::log_verbose!("DNS query name={name} via=in-tunnel failed: {last_error}");
        Err(format!("DNS resolution failed for {name}: {last_error}").into())
    }

    async fn query_in_tunnel_server(
        &self,
        server: SocketAddr,
        query: &[u8],
    ) -> Result<Vec<IpAddr>> {
        let request = query_server(&self.client, &self.tls, self.force_tls, server, query);
        tokio::time::timeout(self.timeout, request)
            .await
            .map_err(|_| format!("DNS query to {server} timed out"))?
    }
}

pub enum Resolver {
    Tunnel(Arc<InTunnelDns>),
    Https(Arc<DohDns>),
}

impl Resolver {
    pub async fn resolve(&self, name: &str) -> Result<Vec<IpAddr>> {
        match self {
            Self::Tunnel(resolver) => resolver.resolve(name).await,
            Self::Https(resolver) => resolver.resolve(name).await,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DohEndpoint {
    url: String,
    host: String,
    server_name: String,
    port: u16,
    addr: Option<SocketAddr>,
    path: String,
}

impl DohEndpoint {
    pub fn parse(url: &str) -> Result<Self> {
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(|| format!("DoH URL must start with https://: {url}"))?;
        if rest.is_empty() {
            return Err(format!("DoH URL is missing a host: {url}").into());
        }
        let (authority, path) = match rest.find('/') {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, "/dns-query"),
        };
        if authority.contains('@') {
            return Err(format!("DoH URL must not contain userinfo: {url}").into());
        }
        if authority.contains('#') || authority.contains('?') {
            return Err(format!("invalid DoH URL authority: {url}").into());
        }
        let (host, port) = parse_doh_authority(authority, url)?;
        let addr = host
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, port));
        Ok(Self {
            url: url.to_string(),
            host: host.clone(),
            server_name: host,
            port,
            addr,
            path: if path.is_empty() {
                "/dns-query".to_string()
            } else {
                path.to_string()
            },
        })
    }

    fn ipv4(ip: Ipv4Addr) -> Self {
        let host = ip.to_string();
        Self {
            url: format!("https://{ip}/dns-query"),
            host: host.clone(),
            server_name: host,
            port: 443,
            addr: Some(SocketAddr::new(IpAddr::V4(ip), 443)),
            path: "/dns-query".to_string(),
        }
    }

    fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match self.port {
            443 => host,
            port => format!("{host}:{port}"),
        }
    }
}

pub fn default_doh_endpoints() -> Vec<DohEndpoint> {
    vec![
        DohEndpoint::ipv4(Ipv4Addr::new(1, 1, 1, 1)),
        DohEndpoint::ipv4(Ipv4Addr::new(1, 0, 0, 1)),
    ]
}

fn parse_doh_authority(authority: &str, url: &str) -> Result<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, suffix) = rest
            .split_once(']')
            .ok_or_else(|| format!("invalid IPv6 host in DoH URL: {url}"))?;
        let port = match suffix {
            "" => 443,
            value => value
                .strip_prefix(':')
                .ok_or_else(|| format!("invalid DoH URL authority: {url}"))?
                .parse::<u16>()
                .map_err(|_| format!("invalid DoH URL port: {url}"))?,
        };
        if host.parse::<Ipv6Addr>().is_err() {
            return Err(format!("invalid IPv6 host in DoH URL: {url}").into());
        }
        return Ok((host.to_string(), port));
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        if !host.contains(':') && !port.is_empty() {
            let port = port
                .parse::<u16>()
                .map_err(|_| format!("invalid DoH URL port: {url}"))?;
            if host.is_empty() {
                return Err(format!("DoH URL is missing a host: {url}").into());
            }
            return Ok((host.to_string(), port));
        }
    }
    if authority.matches(':').count() > 1 {
        return Err(format!("IPv6 hosts in DoH URLs must use brackets: {url}").into());
    }
    if authority.ends_with(':') {
        return Err(format!("invalid DoH URL port: {url}").into());
    }
    if authority.is_empty() {
        return Err(format!("DoH URL is missing a host: {url}").into());
    }
    Ok((authority.to_string(), 443))
}

pub struct DohDns {
    client: Arc<TunnelClient>,
    endpoints: Vec<DohEndpoint>,
    tls: Arc<rustls::ClientConfig>,
    timeout: Duration,
    cache: AnswerCache,
    singleflight: DohSingleflight,
    refreshing: Mutex<HashSet<String>>,
    endpoint_health: Mutex<HashMap<String, EndpointHealth>>,
    fallback: Option<Arc<InTunnelDns>>,
    pool: DohPool,
}

#[derive(Clone, Copy)]
struct EndpointHealth {
    failures: usize,
    retry_at: Instant,
}

const DNS_CACHE_MAX_TTL: u32 = 300;
const DNS_CACHE_MAX_ENTRIES: usize = 4096;
const DNS_NEGATIVE_TTL: u32 = 30;
const DNS_CACHE_STALE_WINDOW: Duration = Duration::from_secs(300);
const DNS_FALLBACK_HEDGE: Duration = Duration::from_millis(750);
const DNS_FALLBACK_TTL: u32 = 60;
const DNS_FAMILY_GRACE: Duration = Duration::from_millis(30);
const DOH_MAX_IDLE_CONNECTIONS: usize = 4;
const DOH_MAX_CONCURRENT_QUERIES: usize = 8;
const DOH_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const DOH_ENDPOINT_BACKOFF: [Duration; 4] = [
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(15),
    Duration::from_secs(30),
];

type DohStream = BufReader<TlsStream<TunnelStream>>;
type SharedDnsResult = std::result::Result<Vec<IpAddr>, String>;
type DohInflight = Arc<Mutex<HashMap<String, Vec<oneshot::Sender<SharedDnsResult>>>>>;

#[derive(Clone, Default)]
struct DohSingleflight {
    inflight: DohInflight,
}

enum DohFlight {
    Leader(DohFlightLeader),
    Follower(oneshot::Receiver<SharedDnsResult>),
}

struct DohFlightLeader {
    inflight: DohInflight,
    key: String,
    completed: bool,
}

impl DohSingleflight {
    fn begin(&self, key: &str) -> DohFlight {
        let mut inflight = self
            .inflight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(waiters) = inflight.get_mut(key) {
            let (sender, receiver) = oneshot::channel();
            waiters.push(sender);
            return DohFlight::Follower(receiver);
        }
        inflight.insert(key.to_string(), Vec::new());
        DohFlight::Leader(DohFlightLeader {
            inflight: self.inflight.clone(),
            key: key.to_string(),
            completed: false,
        })
    }
}

impl DohFlightLeader {
    fn complete(mut self, result: SharedDnsResult) -> SharedDnsResult {
        let waiters = self
            .inflight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.key)
            .unwrap_or_default();
        self.completed = true;
        for waiter in waiters {
            let _ = waiter.send(result.clone());
        }
        result
    }
}

impl Drop for DohFlightLeader {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let waiters = self
            .inflight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.key)
            .unwrap_or_default();
        for waiter in waiters {
            let _ = waiter.send(Err("DNS lookup was cancelled".to_string()));
        }
    }
}

struct DohConnection {
    stream: DohStream,
    last_used: Instant,
}

struct DohPool {
    idle: Mutex<HashMap<String, Vec<DohConnection>>>,
    permits: Semaphore,
}

impl Default for DohPool {
    fn default() -> Self {
        Self {
            idle: Mutex::new(HashMap::new()),
            permits: Semaphore::new(DOH_MAX_CONCURRENT_QUERIES),
        }
    }
}

impl DohPool {
    fn take(&self, key: &str) -> Option<DohConnection> {
        let mut idle = self.idle.lock().ok()?;
        if let Some(connections) = idle.get_mut(key) {
            while let Some(connection) = connections.pop() {
                if connection.last_used.elapsed() < DOH_IDLE_TIMEOUT {
                    return Some(connection);
                }
            }
        }
        None
    }

    fn put(&self, key: &str, mut connection: DohConnection) {
        let Ok(mut idle) = self.idle.lock() else {
            return;
        };
        let connections = idle.entry(key.to_string()).or_default();
        if connections.len() >= DOH_MAX_IDLE_CONNECTIONS {
            return;
        }
        connection.last_used = Instant::now();
        connections.push(connection);
    }
}

#[derive(Clone, Default)]
struct DnsAnswer {
    addresses: Vec<IpAddr>,
    ttl: Option<u32>,
    negative: bool,
}

impl DnsAnswer {
    fn merge(&mut self, other: Self) {
        if other.negative && self.addresses.is_empty() {
            self.negative = true;
        }
        for address in other.addresses {
            if !self.addresses.contains(&address) {
                self.addresses.push(address);
                self.negative = false;
            }
        }
        self.ttl = match (self.ttl, other.ttl) {
            (Some(left), Some(right)) => Some(left.min(right)),
            (Some(ttl), None) | (None, Some(ttl)) => Some(ttl),
            (None, None) => None,
        };
    }

    fn is_positive(&self) -> bool {
        !self.addresses.is_empty()
    }

    fn is_negative(&self) -> bool {
        self.negative && self.addresses.is_empty()
    }
}

#[derive(Clone)]
struct CacheEntry {
    answer: DnsAnswer,
    expires: Instant,
    stale_until: Instant,
}

enum CacheLookup {
    Fresh(DnsAnswer),
    Stale(DnsAnswer),
    Miss,
}

#[derive(Default)]
struct AnswerCache {
    entries: Mutex<HashMap<String, CacheEntry>>,
}

impl AnswerCache {
    fn get(&self, name: &str) -> CacheLookup {
        let now = Instant::now();
        let Ok(mut entries) = self.entries.lock() else {
            return CacheLookup::Miss;
        };
        match entries.get(name) {
            Some(entry) if entry.expires > now => CacheLookup::Fresh(entry.answer.clone()),
            Some(entry) if entry.answer.is_positive() && entry.stale_until > now => {
                CacheLookup::Stale(entry.answer.clone())
            }
            Some(_) => {
                entries.remove(name);
                CacheLookup::Miss
            }
            None => CacheLookup::Miss,
        }
    }

    fn put(&self, name: &str, answer: &DnsAnswer) {
        let ttl = if answer.is_negative() {
            answer.ttl.unwrap_or(DNS_NEGATIVE_TTL).max(1)
        } else if answer.is_positive() {
            match answer.ttl.filter(|ttl| *ttl > 0) {
                Some(ttl) => ttl,
                None => return,
            }
        } else {
            return;
        };
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        let now = Instant::now();
        entries.retain(|_, entry| entry.stale_until > now);
        if !entries.contains_key(name) && entries.len() >= DNS_CACHE_MAX_ENTRIES {
            if let Some(oldest) = entries
                .iter()
                .min_by_key(|(_, entry)| entry.expires)
                .map(|(name, _)| name.clone())
            {
                entries.remove(&oldest);
            }
        }
        let expires = now + Duration::from_secs(u64::from(ttl.min(DNS_CACHE_MAX_TTL)));
        let stale_until = if answer.is_positive() {
            expires + DNS_CACHE_STALE_WINDOW
        } else {
            expires
        };
        entries.insert(
            name.to_string(),
            CacheEntry {
                answer: answer.clone(),
                expires,
                stale_until,
            },
        );
    }
}

impl DohDns {
    pub fn new(client: Arc<TunnelClient>, timeout: Duration) -> Result<Self> {
        Self::with_endpoints(client, timeout, default_doh_endpoints())
    }

    pub fn with_endpoints(
        client: Arc<TunnelClient>,
        timeout: Duration,
        endpoints: Vec<DohEndpoint>,
    ) -> Result<Self> {
        if endpoints.is_empty() {
            return Err("at least one DoH endpoint is required".into());
        }
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            client,
            endpoints,
            tls: Arc::new(tls),
            timeout,
            cache: AnswerCache::default(),
            singleflight: DohSingleflight::default(),
            refreshing: Mutex::new(HashSet::new()),
            endpoint_health: Mutex::new(HashMap::new()),
            fallback: None,
            pool: DohPool::default(),
        })
    }

    pub fn with_fallback(mut self, fallback: Arc<InTunnelDns>) -> Self {
        self.fallback = Some(fallback);
        self
    }

    pub async fn resolve(self: &Arc<Self>, name: &str) -> Result<Vec<IpAddr>> {
        let cache_key = name.trim_end_matches('.').to_ascii_lowercase();
        match self.cache.get(&cache_key) {
            CacheLookup::Fresh(answer) => {
                log_dns_answer(name, "cache", &answer);
                return cached_answer(name, answer);
            }
            CacheLookup::Stale(answer) => {
                if answer.is_positive() {
                    log_dns_answer(name, "cache/stale", &answer);
                    self.spawn_refresh(name, &cache_key);
                    return Ok(answer.addresses);
                }
            }
            CacheLookup::Miss => {}
        }
        crate::log_verbose!(
            "DNS query name={name} type=A+AAAA via=DoH endpoints=[{}]",
            self.endpoints
                .iter()
                .map(|endpoint| endpoint.url.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );

        let leader = match self.singleflight.begin(&cache_key) {
            DohFlight::Leader(leader) => leader,
            DohFlight::Follower(receiver) => {
                return match receiver.await {
                    Ok(Ok(addresses)) => Ok(addresses),
                    Ok(Err(err)) => Err(err.into()),
                    Err(_) => Err("DNS lookup leader closed".into()),
                };
            }
        };
        let result = self.resolve_uncached(name, &cache_key).await;
        let shared = match &result {
            Ok(addresses) => Ok(addresses.clone()),
            Err(err) => Err(err.to_string()),
        };
        match leader.complete(shared) {
            Ok(addresses) => Ok(addresses),
            Err(err) => Err(err.into()),
        }
    }

    fn spawn_refresh(self: &Arc<Self>, name: &str, cache_key: &str) {
        let should_spawn = self
            .refreshing
            .lock()
            .map(|mut refreshing| refreshing.insert(cache_key.to_string()))
            .unwrap_or(false);
        if !should_spawn {
            return;
        }
        let resolver = self.clone();
        let name = name.to_string();
        let cache_key = cache_key.to_string();
        tokio::spawn(async move {
            let _ = resolver.resolve_uncached(&name, &cache_key).await;
            if let Ok(mut refreshing) = resolver.refreshing.lock() {
                refreshing.remove(&cache_key);
            }
        });
    }

    fn available_endpoints(&self) -> Vec<DohEndpoint> {
        let now = Instant::now();
        let Ok(health) = self.endpoint_health.lock() else {
            return self.endpoints.clone();
        };
        self.endpoints
            .iter()
            .filter(|endpoint| {
                health
                    .get(&endpoint.url)
                    .is_none_or(|state| state.retry_at <= now)
            })
            .cloned()
            .collect()
    }

    fn record_endpoint_success(&self, endpoint: &DohEndpoint) {
        if let Ok(mut health) = self.endpoint_health.lock() {
            health.remove(&endpoint.url);
        }
    }

    fn record_endpoint_failure(&self, endpoint: &DohEndpoint) {
        let Ok(mut health) = self.endpoint_health.lock() else {
            return;
        };
        let state = health
            .entry(endpoint.url.clone())
            .or_insert(EndpointHealth {
                failures: 0,
                retry_at: Instant::now(),
            });
        let backoff = DOH_ENDPOINT_BACKOFF[state.failures.min(DOH_ENDPOINT_BACKOFF.len() - 1)];
        state.failures = state.failures.saturating_add(1);
        state.retry_at = Instant::now() + backoff;
    }

    async fn resolve_uncached(&self, name: &str, cache_key: &str) -> Result<Vec<IpAddr>> {
        type DnsAttempt<'a> =
            Pin<Box<dyn Future<Output = (&'static str, Result<DnsAnswer>)> + Send + 'a>>;

        let mut attempts: FuturesUnordered<DnsAttempt<'_>> = FuturesUnordered::new();
        attempts.push(Box::pin(
            async move { ("DoH", self.resolve_doh(name).await) },
        ));
        if let Some(fallback) = &self.fallback {
            let fallback = fallback.clone();
            let name = name.to_string();
            attempts.push(Box::pin(async move {
                tokio::time::sleep(DNS_FALLBACK_HEDGE).await;
                let result = fallback.resolve(&name).await.map(|addresses| DnsAnswer {
                    addresses,
                    ttl: Some(DNS_FALLBACK_TTL),
                    negative: false,
                });
                ("fallback DNS", result)
            }));
        }

        let mut errors = Vec::new();
        while let Some((source, outcome)) = attempts.next().await {
            match outcome {
                Ok(answer) if answer.is_positive() => {
                    log_dns_answer(name, source, &answer);
                    self.cache.put(cache_key, &answer);
                    return Ok(answer.addresses);
                }
                Ok(answer) if answer.is_negative() => {
                    log_dns_answer(name, source, &answer);
                    self.cache.put(cache_key, &answer);
                    return cached_answer(name, answer);
                }
                Ok(_) => {}
                Err(err) => {
                    crate::log_verbose!("DNS attempt name={name} via={source} failed: {err}");
                    errors.push(format!("{source}: {err}"));
                }
            }
        }
        crate::log_verbose!(
            "DNS query name={name} via=DoH+fallback failed: {}",
            errors.join("; ")
        );
        Err(format!("DNS resolution failed for {name}: {}", errors.join("; ")).into())
    }

    async fn resolve_doh(&self, name: &str) -> Result<DnsAnswer> {
        let endpoints = self.available_endpoints();
        if endpoints.is_empty() {
            return Err("all DoH endpoints are cooling down".into());
        }
        let deadline = tokio::time::Instant::now() + self.timeout;
        let mut pending = FuturesUnordered::new();
        for endpoint in &endpoints {
            pending.push(async move {
                let result = self.resolve_via(endpoint, name, deadline).await;
                (result, endpoint)
            });
        }
        let mut errors = Vec::new();
        while let Some((outcome, endpoint)) = pending.next().await {
            match outcome {
                Ok(answer) if answer.is_positive() || answer.is_negative() => {
                    self.record_endpoint_success(endpoint);
                    return Ok(answer);
                }
                Ok(_) => {}
                Err(err) => {
                    self.record_endpoint_failure(endpoint);
                    errors.push(format!("{}: {err}", endpoint.url));
                }
            }
        }
        Err(format!("all DoH endpoints failed: {}", errors.join("; ")).into())
    }

    async fn resolve_via(
        &self,
        endpoint: &DohEndpoint,
        name: &str,
        deadline: tokio::time::Instant,
    ) -> Result<DnsAnswer> {
        let id4 = random_id();
        let id6 = random_id();
        let query4 = build_query(name, 1, id4);
        let query6 = build_query(name, 28, id6);
        let pending = FuturesUnordered::new();
        pending.push(self.exchange(endpoint, &query4, deadline));
        pending.push(self.exchange(endpoint, &query6, deadline));

        let (answer, errors) = collect_doh_answers(pending, deadline).await;
        if answer.is_positive() || answer.is_negative() {
            Ok(answer)
        } else if !errors.is_empty() {
            let mut unique = Vec::new();
            for error in errors {
                if !unique.contains(&error) {
                    unique.push(error);
                }
            }
            Err(format!(
                "DoH query to {} failed: {}",
                endpoint.url,
                unique.join("; ")
            )
            .into())
        } else {
            Err(format!("DoH query to {} returned no addresses", endpoint.url).into())
        }
    }

    async fn exchange(
        &self,
        endpoint: &DohEndpoint,
        query: &[u8],
        deadline: tokio::time::Instant,
    ) -> Result<DnsAnswer> {
        let _permit = self
            .pool
            .permits
            .acquire()
            .await
            .map_err(|_| "DoH connection pool is closed")?;
        let mut retry_with_fresh = false;
        for _ in 0..2 {
            let pooled = if retry_with_fresh {
                None
            } else {
                self.pool.take(&endpoint.url)
            };
            let reused = pooled.is_some();
            let mut connection = match pooled {
                Some(connection) => connection,
                None => self.connect(endpoint, deadline).await?,
            };
            match self
                .exchange_on(&mut connection.stream, endpoint, query, deadline)
                .await
            {
                Ok((answer, reusable)) => {
                    if reusable {
                        self.pool.put(&endpoint.url, connection);
                    }
                    return Ok(answer);
                }
                Err(err) if reused => {
                    retry_with_fresh = true;
                    crate::log_warn!(
                        "Reused DoH connection to {} failed: {err}; reconnecting",
                        endpoint.url
                    );
                }
                Err(err) => return Err(err),
            }
        }
        Err(format!("DoH query to {} failed", endpoint.url).into())
    }

    async fn connect(
        &self,
        endpoint: &DohEndpoint,
        deadline: tokio::time::Instant,
    ) -> Result<DohConnection> {
        let addresses = self.endpoint_addresses(endpoint, deadline).await?;
        let mut pending = FuturesUnordered::new();
        for addr in addresses {
            pending.push(async move { (addr, self.connect_addr(endpoint, addr, deadline).await) });
        }
        let mut last_error = None;
        while let Some((addr, result)) = pending.next().await {
            match result {
                Ok(connection) => return Ok(connection),
                Err(err) => last_error = Some(format!("{addr}: {err}")),
            }
        }
        Err(last_error
            .unwrap_or_else(|| format!("DoH endpoint {} has no usable address", endpoint.url))
            .into())
    }

    async fn endpoint_addresses(
        &self,
        endpoint: &DohEndpoint,
        deadline: tokio::time::Instant,
    ) -> Result<Vec<SocketAddr>> {
        if let Some(addr) = endpoint.addr {
            return Ok(vec![addr]);
        }
        let fallback = self.fallback.as_ref().ok_or_else(|| {
            format!(
                "DoH hostname resolution requires a DNS resolver: {}",
                endpoint.host
            )
        })?;
        let addresses = tokio::time::timeout_at(deadline, fallback.resolve(&endpoint.host))
            .await
            .map_err(|_| format!("DoH hostname resolution for {} timed out", endpoint.host))??;
        if addresses.is_empty() {
            return Err(format!(
                "DoH hostname resolution for {} returned no addresses",
                endpoint.host
            )
            .into());
        }
        let mut addresses: Vec<_> = addresses
            .into_iter()
            .map(|ip| SocketAddr::new(ip, endpoint.port))
            .collect();
        addresses.sort_by_key(SocketAddr::is_ipv6);
        Ok(addresses)
    }

    async fn connect_addr(
        &self,
        endpoint: &DohEndpoint,
        addr: SocketAddr,
        deadline: tokio::time::Instant,
    ) -> Result<DohConnection> {
        let stream = tokio::time::timeout_at(deadline, self.client.dial(&addr.to_string()))
            .await
            .map_err(|_| "DoH TCP connect timed out".to_string())?
            .map_err(|err| format!("DoH TCP connect failed: {err}"))?;
        let server_name = if let Ok(ip) = endpoint.server_name.parse::<IpAddr>() {
            ServerName::IpAddress(ip.into())
        } else {
            ServerName::try_from(endpoint.server_name.clone())?
        };
        let stream = tokio::time::timeout_at(
            deadline,
            TlsConnector::from(self.tls.clone()).connect(server_name, stream),
        )
        .await
        .map_err(|_| "DoH TLS handshake timed out".to_string())?
        .map_err(|err| format!("DoH TLS handshake failed: {err}"))?;
        Ok(DohConnection {
            stream: BufReader::new(stream),
            last_used: Instant::now(),
        })
    }

    async fn exchange_on(
        &self,
        stream: &mut DohStream,
        endpoint: &DohEndpoint,
        query: &[u8],
        deadline: tokio::time::Instant,
    ) -> Result<(DnsAnswer, bool)> {
        let headers = [
            (
                "Content-Type".to_string(),
                "application/dns-message".to_string(),
            ),
            ("Accept".to_string(), "application/dns-message".to_string()),
        ];
        let authority = endpoint.authority();
        let (status, body, reusable) = tokio::time::timeout_at(
            deadline,
            crate::http1::request_with_stream_keepalive(
                stream,
                "POST",
                &authority,
                &endpoint.path,
                &headers,
                Some(query),
            ),
        )
        .await
        .map_err(|_| format!("DoH HTTP response from {} timed out", endpoint.url))?
        .map_err(|err| format!("DoH HTTP request to {} failed: {err}", endpoint.url))?;
        if status != 200 {
            return Err(format!("DoH request rejected with HTTP status {status}").into());
        }
        Ok((
            parse_response_checked_with_ttl(&body, query_id(query)),
            reusable,
        ))
    }
}

fn cached_answer(name: &str, answer: DnsAnswer) -> Result<Vec<IpAddr>> {
    if answer.is_positive() {
        Ok(answer.addresses)
    } else if answer.is_negative() {
        Err(format!("DNS name {name} does not exist (cached negative answer)").into())
    } else {
        Err(format!("DNS resolution failed for {name}: no cached addresses").into())
    }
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
    parse_response_with_ttl(response).addresses
}

fn parse_response_with_ttl(response: &[u8]) -> DnsAnswer {
    if response.len() < 12 {
        return DnsAnswer::default();
    }
    let rcode = response[3] & 0x0f;
    if rcode == 3 {
        return DnsAnswer {
            addresses: Vec::new(),
            ttl: Some(DNS_NEGATIVE_TTL),
            negative: true,
        };
    }
    if rcode != 0 {
        return DnsAnswer::default();
    }
    let questions = u16::from_be_bytes([response[4], response[5]]) as usize;
    let answers = u16::from_be_bytes([response[6], response[7]]) as usize;
    let mut offset = 12usize;
    for _ in 0..questions {
        offset = match skip_name(response, offset) {
            Some(offset) => offset + 4,
            None => return DnsAnswer::default(),
        };
    }
    let mut addresses = Vec::new();
    let mut ttl = None;
    let mut malformed = false;
    for _ in 0..answers {
        offset = match skip_name(response, offset) {
            Some(offset) => offset,
            None => {
                malformed = true;
                break;
            }
        };
        if offset + 10 > response.len() {
            malformed = true;
            break;
        }
        let kind = u16::from_be_bytes([response[offset], response[offset + 1]]);
        let record_ttl = u32::from_be_bytes([
            response[offset + 4],
            response[offset + 5],
            response[offset + 6],
            response[offset + 7],
        ]);
        let length = u16::from_be_bytes([response[offset + 8], response[offset + 9]]) as usize;
        offset += 10;
        if offset + length > response.len() {
            malformed = true;
            break;
        }
        match kind {
            1 if length == 4 => {
                addresses.push(IpAddr::V4(Ipv4Addr::new(
                    response[offset],
                    response[offset + 1],
                    response[offset + 2],
                    response[offset + 3],
                )));
                ttl = Some(ttl.map_or(record_ttl, |current: u32| current.min(record_ttl)));
            }
            28 if length == 16 => {
                let mut raw = [0u8; 16];
                raw.copy_from_slice(&response[offset..offset + 16]);
                addresses.push(IpAddr::V6(Ipv6Addr::from(raw)));
                ttl = Some(ttl.map_or(record_ttl, |current: u32| current.min(record_ttl)));
            }
            _ => {}
        }
        offset += length;
    }
    if malformed {
        return DnsAnswer::default();
    }
    if addresses.is_empty() {
        DnsAnswer {
            addresses,
            ttl: Some(DNS_NEGATIVE_TTL),
            negative: true,
        }
    } else {
        DnsAnswer {
            addresses,
            ttl,
            negative: false,
        }
    }
}

fn query_id(query: &[u8]) -> u16 {
    query
        .get(..2)
        .map(|id| u16::from_be_bytes([id[0], id[1]]))
        .unwrap_or(0)
}

fn parse_response_checked(response: &[u8], expected_id: u16) -> Vec<IpAddr> {
    parse_response_checked_with_ttl(response, expected_id).addresses
}

fn parse_response_checked_with_ttl(response: &[u8], expected_id: u16) -> DnsAnswer {
    if response.len() < 12 {
        return DnsAnswer::default();
    }
    let rcode = response[3] & 0x0f;
    if response.len() < 12
        || response[..2] != expected_id.to_be_bytes()
        || response[2] & 0x80 == 0
        || !matches!(rcode, 0 | 3)
    {
        return DnsAnswer::default();
    }
    parse_response_with_ttl(response)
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
        response[3] = 0;
        assert_eq!(parse_response_with_ttl(&response).ttl, Some(60));
        response[3] = 3;
        assert!(parse_response_checked_with_ttl(&response, 0x1234).is_negative());
    }

    #[test]
    fn caches_positive_and_negative_answers() {
        let cache = AnswerCache::default();
        let answer = DnsAnswer {
            addresses: vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
            ttl: Some(60),
            negative: false,
        };
        cache.put("example.com", &answer);
        let CacheLookup::Fresh(cached) = cache.get("example.com") else {
            panic!("expected a fresh cache entry");
        };
        assert_eq!(cached.addresses, answer.addresses);

        let negative = DnsAnswer {
            addresses: Vec::new(),
            ttl: Some(30),
            negative: true,
        };
        cache.put("missing.example", &negative);
        let CacheLookup::Fresh(cached) = cache.get("missing.example") else {
            panic!("expected a fresh negative entry");
        };
        assert!(cached.is_negative());

        cache.put(
            "zero.example",
            &DnsAnswer {
                addresses: vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 5))],
                ttl: Some(0),
                negative: false,
            },
        );
        assert!(matches!(cache.get("zero.example"), CacheLookup::Miss));
    }

    #[test]
    fn expired_positive_answers_remain_available_as_stale() {
        let cache = AnswerCache::default();
        let answer = DnsAnswer {
            addresses: vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
            ttl: Some(60),
            negative: false,
        };
        cache.put("example.com", &answer);
        {
            let mut entries = cache.entries.lock().unwrap();
            let entry = entries.get_mut("example.com").unwrap();
            entry.expires = Instant::now() - Duration::from_secs(1);
            entry.stale_until = Instant::now() + Duration::from_secs(60);
        }
        let CacheLookup::Stale(cached) = cache.get("example.com") else {
            panic!("expected a stale cache entry");
        };
        assert_eq!(cached.addresses, answer.addresses);
    }

    #[test]
    fn cache_evicts_entries_at_the_capacity_limit() {
        let cache = AnswerCache::default();
        let answer = DnsAnswer {
            addresses: vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
            ttl: Some(60),
            negative: false,
        };
        for index in 0..DNS_CACHE_MAX_ENTRIES + 1 {
            cache.put(&format!("host{index}.example"), &answer);
        }
        let entries = cache.entries.lock().unwrap();
        assert_eq!(entries.len(), DNS_CACHE_MAX_ENTRIES);
        assert!(entries.contains_key(&format!("host{DNS_CACHE_MAX_ENTRIES}.example")));
    }

    #[tokio::test]
    async fn singleflight_shares_one_leader_result() {
        let flights = DohSingleflight::default();
        let DohFlight::Leader(leader) = flights.begin("example.com") else {
            panic!("first lookup should lead");
        };
        let DohFlight::Follower(first) = flights.begin("example.com") else {
            panic!("second lookup should follow");
        };
        let DohFlight::Follower(second) = flights.begin("example.com") else {
            panic!("third lookup should follow");
        };

        let addresses = vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))];
        assert_eq!(leader.complete(Ok(addresses.clone())).unwrap(), addresses);
        assert_eq!(first.await.unwrap().unwrap(), addresses);
        assert_eq!(second.await.unwrap().unwrap(), addresses);
        assert!(matches!(flights.begin("example.com"), DohFlight::Leader(_)));
    }

    #[tokio::test]
    async fn singleflight_cancellation_releases_followers() {
        let flights = DohSingleflight::default();
        let DohFlight::Leader(leader) = flights.begin("example.com") else {
            panic!("first lookup should lead");
        };
        let DohFlight::Follower(follower) = flights.begin("example.com") else {
            panic!("second lookup should follow");
        };

        drop(leader);
        assert!(follower.await.unwrap().is_err());
        assert!(matches!(flights.begin("example.com"), DohFlight::Leader(_)));
    }

    #[test]
    fn parses_doh_urls() {
        let endpoint = DohEndpoint::parse("https://9.9.9.9/dns-query").unwrap();
        assert_eq!(endpoint.addr, Some("9.9.9.9:443".parse().unwrap()));
        assert_eq!(endpoint.host, "9.9.9.9");
        assert_eq!(endpoint.path, "/dns-query");
        assert_eq!(endpoint.authority(), "9.9.9.9");

        let endpoint = DohEndpoint::parse("https://1.1.1.1:8443/custom-query").unwrap();
        assert_eq!(endpoint.addr, Some("1.1.1.1:8443".parse().unwrap()));
        assert_eq!(endpoint.authority(), "1.1.1.1:8443");
        assert_eq!(endpoint.path, "/custom-query");

        let endpoint = DohEndpoint::parse("https://[2606:4700:4700::1111]/dns-query").unwrap();
        assert_eq!(
            endpoint.addr,
            Some("[2606:4700:4700::1111]:443".parse().unwrap())
        );
        assert_eq!(endpoint.authority(), "[2606:4700:4700::1111]");

        let endpoint = DohEndpoint::parse("https://dns.example/dns-query").unwrap();
        assert_eq!(endpoint.addr, None);
        assert_eq!(endpoint.host, "dns.example");
    }

    #[test]
    fn rejects_invalid_doh_urls() {
        assert!(DohEndpoint::parse("http://1.1.1.1/dns-query").is_err());
        assert!(DohEndpoint::parse("https:///dns-query").is_err());
        assert!(DohEndpoint::parse("https://1.1.1.1:bad/dns-query").is_err());
        assert!(DohEndpoint::parse("https://[::1/dns-query").is_err());
    }

    #[test]
    fn default_doh_endpoints_use_cloudflare_ips() {
        let endpoints = default_doh_endpoints();
        assert_eq!(endpoints.len(), 2);
        assert_eq!(endpoints[0].url, "https://1.1.1.1/dns-query");
        assert_eq!(endpoints[0].host, "1.1.1.1");
        assert_eq!(endpoints[0].addr, Some("1.1.1.1:443".parse().unwrap()));
    }
}
