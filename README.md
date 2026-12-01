# carp

`carp` is a Cloudflare WARP client written in Rust. It registers a WARP device,
enrolls a P-256 key, and speaks MASQUE over HTTP/3:

- `CONNECT-IP` (`cf-connect-ip`) for full IP tunneling;
- plain `CONNECT` for TCP flows through Cloudflare's L4 proxy;
- HTTP Datagrams and capsules for packet transport.

The design is documented in `spec/0001-masque-warp-client.md`.

## Build

```sh
cargo build --release
```

The build uses the dependencies pinned in `Cargo.lock`. To run tests that open
loopback sockets:

```sh
cargo test
```

## Homebrew

On macOS, install the latest universal build from the Homebrew tap:

```sh
brew install duanckham/carp/carp
```

Or tap the repository once and then use the short formula name:

```sh
brew tap duanckham/carp
brew install carp
```

## Release Builds

Pushes to a `release/x.y.z` branch build a universal macOS binary for arm64 and
x86_64. The workflow publishes it as a prerelease tagged
`carp-release-<version>-<short-sha>`, with a `.tar.gz` archive and SHA-256
checksum. The raw universal `carp` binary is also attached. It keeps the 50
most recent `carp-release-*` builds and removes older releases and tags.

```sh
tar -xzf carp-<version>-<short-sha>-macos-universal.tar.gz
./carp --version
```

## Register

```sh
./target/release/carp register --accept-tos
```

This writes `~/.carp/config.json` with the device key, WARP endpoints, assigned
tunnel addresses, and access token. The directory is created with mode `0700`
and the file with mode `0600`. Use `--config <PATH>` to override the location.
An older `config.json` in the working directory is no longer picked up by
default; move it to `~/.carp/config.json` or pass `--config`.
Re-run `enroll` if the key needs to be replaced:

`--accept-tos` is the non-interactive form of the Terms of Service prompt. It
confirms that you accept Cloudflare's application terms and allows registration
to continue without a `y/n` question.

```sh
./target/release/carp enroll --regen-key
```

Account and licence management:

```sh
carp account info
carp account devices
carp account set <LICENCE-KEY>
carp account reset
```

## Proxy Modes

Running `carp` with no subcommand is equivalent to `carp socks`; options can be
passed directly, for example `carp --port 20000`.

SOCKS5 with TCP and UDP ASSOCIATE:

```sh
carp socks
```

The full `socks` command defaults to `127.0.0.1:3333`, TCP/HTTP/2 CONNECT-IP,
DoH resolution inside the tunnel, and the SNI `mp.weixin.qq.com`. Override any
of them with `--bind`, `--port`, `--http2=false`, `--no-doh`, or
`--sni-address`.

Add `--hybrid` to prefer Cloudflare's L4 CONNECT service for TCP. If L4 fails
or exceeds `--hybrid-timeout` (default 2s), that connection immediately falls
back to the CONNECT-IP userspace stack. UDP keeps using CONNECT-IP; all DNS
queries use TCP flows through the tunnel.

```sh
carp socks --hybrid
carp socks --hybrid --l4-sni-address consumer-masque-proxy.cloudflareclient.com
```

TCP-only SOCKS5 over direct HTTP/3 CONNECT streams:

```sh
carp l4-socks --bind 127.0.0.1 --port 1080
```

HTTP proxy with CONNECT and forward support:

```sh
carp http-proxy --bind 127.0.0.1 --port 8000
carp l4-http-proxy --bind 127.0.0.1 --port 8000
```

Port forwarding in both directions:

```sh
carp portfw -L 8080:example.com:80
carp portfw -R 100.96.0.3:8080:localhost:8080
```

Both forms use `[bind:]local_port:remote_host:remote_port`. `-L` listens on
the host and connects through the tunnel. `-R` listens on the tunnel address
and connects to a local TCP service. Multiple `-L` and `-R` mappings share one
tunnel.

### Background Mode

On Unix, add `--daemon` to detach the proxy, create a new session, and run in
the background. The parent exits after the child starts. Standard output and
errors are discarded; log records go to the log file.

```sh
carp --daemon socks
kill "$(cat ~/.carp/carp.pid)"
```

Daemon mode writes the PID to `~/.carp/carp.pid` and logs to
`~/.carp/carp.log`. Logs roll at 20 MiB and keep at most 5 files:
`carp.log`, `carp.log.1` through `carp.log.4`. `--log-file <PATH>` overrides
the log path. Starting a second daemon with a live PID file fails, and the PID
file is removed on normal exit. In foreground mode logs still go to standard
output and error.
`--daemon` is not available for interactive commands such as `register` and
`account`, and it does not add automatic restart. Use a launchd or systemd
service when you need restart-on-failure or startup at login.

### DNS

Every DNS lookup goes through the MASQUE tunnel over TCP. There is no
host-side resolver and no UDP/53 DNS path. `-d, --dns` selects plain
DNS-over-TCP resolvers (`IP` or `IP:PORT`, repeatable); port 853 uses
DNS-over-TLS over the same tunnel TCP connection.

DoH resolves names with DNS over HTTPS inside the tunnel, matching Cloudflare's
`Traffic and DNS (HTTPS)` client mode. `--doh <URL>` enables DoH and can be
repeated; each URL must start with `https://`. The URL host may be an IP
address or a hostname. Hostnames are bootstrapped through the plain DNS
fallback, so they do not depend on the host resolver.

```sh
carp socks --doh https://1.1.1.1/dns-query
carp socks \
  --doh https://1.1.1.1/dns-query \
  --doh https://9.9.9.9/dns-query
```

The `socks` command enables DoH by default with
`https://1.1.1.1/dns-query` and `https://1.0.0.1/dns-query`, and uses a
5 second default timeout. Use `--no-doh` to switch to plain DNS over tunnel
TCP. The `http-proxy`, `l4-*`, and `portfw` modes enable DoH only when
`--doh` is supplied.
A and AAAA queries run concurrently, resolver endpoints are raced, and
successful answers are cached for their DNS TTL (up to 300 seconds). Concurrent
lookups for the same name share one in-flight request, and the cache is capped
at 4096 entries with expired and oldest entries evicted first.
DoH reuses persistent HTTP/1.1 connections from a bounded per-endpoint pool,
all carried over tunnel TCP.

Add the global `--verbose` option to log each DNS query, the resolver path,
and the returned A/AAAA records with their TTL:

```sh
carp --verbose socks
```

```sh
carp socks --no-doh
carp socks --http2=false
carp portfw --doh https://1.1.1.1/dns-query -L 8080:example.com:80
```

### TUN Mode

On Linux, with root privileges and `iproute2`:

```sh
sudo carp nativetun --interface-name carp0
```

The device is configured with the assigned IPv4/IPv6 addresses and an MTU of
1280. Use `--no-iproute2` to manage addresses yourself.

On Windows, place `wintun.dll` next to `carp.exe` and run from an elevated
prompt:

```powershell
carp.exe nativetun --interface-name carp0
```

The adapter is created and configured with `netsh`. Windows must be able to
load the supplied Wintun DLL.

## Authentication

Both proxy modes accept optional credentials:

```sh
carp socks -u user -w pass
carp http-proxy -u user -w pass
```

SOCKS5 uses username/password authentication; the HTTP proxy uses Basic
authentication.

## Options

Common tunnel options:

| Flag | Meaning |
|---|---|
| `-b, --bind` | Listen address, default `127.0.0.1` |
| `-p, --port` | Listen port: `socks` default 3333, `l4-socks` 1080, HTTP proxies 8000 |
| `-P, --connect-port` | MASQUE port, default 443 |
| `-6, --ipv6` | Prefer the IPv6 endpoint |
| `-s, --sni-address` | TLS server name; `socks` default `mp.weixin.qq.com` |
| `-k, --keepalive-period` | QUIC keepalive, default 30s |
| `-i, --initial-packet-size` | Custom initial MTU |
| `-r, --reconnect-delay` | Delay between reconnect attempts |
| `--udp-timeout` | Idle timeout for SOCKS UDP flows, default 60s; `0` disables expiry |
| `-F, --no-tunnel-ipv4` | Disable the tunnel's IPv4 address for IP-stack traffic |
| `-S, --no-tunnel-ipv6` | Disable the tunnel's IPv6 address for IP-stack traffic |
| `-d, --dns` | Plain DNS-over-TCP resolver through the tunnel; repeatable |
| `--doh <URL>` | DoH endpoint over tunnel TCP; repeatable; default on for `socks` |
| `--no-doh` | Disable DoH and use plain DNS over tunnel TCP |
| `--daemon` | Detach and run in the background (Unix); PID in `~/.carp/carp.pid` |
| `--log-file` | Daemon log file, default `~/.carp/carp.log`; rolls at 20 MiB, keeps 5 files |
| `--http2` | Use TCP/HTTP/2 CONNECT-IP; default on for `socks` |
| `--hybrid` | Prefer L4 CONNECT for TCP and fall back to CONNECT-IP |
| `--l4-sni-address` | L4 CONNECT TLS server name, default `consumer-masque-proxy.cloudflareclient.com` |
| `--hybrid-timeout` | L4 attempt timeout before fallback, default 2s |
| `--dont-always-reconnect` | In `portfw`, reconnect only when new activity arrives |
| `--insecure` | Disable endpoint key pinning |
| `--on-connect` / `--on-disconnect` | Hook executables, context in `CARP_*` env vars |

Durations accept plain seconds or `ms`, `s`, `m`, `h` suffixes.

## How It Works

1. TLS uses the enrolled P-256 key as a client certificate and pins the server
   certificate's SubjectPublicKeyInfo to the enrolled endpoint key. QUIC uses
   20-byte connection IDs for compatibility with the service.
2. The client opens HTTP/3 control and QPACK streams and requests
   `cf-connect-ip` from `cloudflareaccess.com`. With `--http2`, it instead
   sends a bidirectional HTTP/2 CONNECT stream with `cf-connect-proto`.
3. After a `200` response, IP packets are prefixed with the quarter stream ID
   and context ID 0 and sent as QUIC datagrams.
4. HTTP/2 mode carries each IP packet directly in a `DATAGRAM` capsule, matching
   Cloudflare's HTTP/2 CONNECT-IP framing. The control API and HTTP/2
   connection can traverse an environment-configured `HTTPS_PROXY`, with
   `NO_PROXY` exclusions.
5. Full proxy and port forwarding modes run a userspace TCP stack over the IP
   tunnel. It performs active and passive handshakes, tracks acknowledgements
   and windows, adopts the peer's MSS, scales the receive window to 4 MiB,
   estimates RTT/RTO, negotiates SACK, performs fast retransmit, probes zero
   windows, and handles half-closes.
6. TCP-only L4 modes open one HTTP/3 CONNECT stream per connection to
   `consumer-masque-proxy.cloudflareclient.com`.
7. SOCKS5 UDP builds real IPv4/IPv6 UDP packets and sends them through the
   CONNECT-IP tunnel. Each subscription uses a distinct source port so separate
   associations do not share replies. Oversized packets are fragmented;
   inbound fragments are reassembled with bounded state.
8. `--hybrid` TCP flows try L4 CONNECT first, with a 2 second default timeout.
   A failure enters a 5/15/60 second cooldown and that flow falls back to the
   userspace CONNECT-IP path. UDP and DNS are unaffected.
9. CONNECT-IP endpoint candidates are raced across the preferred address
   family, the other family, and ports 443/500. If the selected transport
   cannot establish any endpoint within 10 seconds, the client tries the other
   MASQUE transport (HTTP/2 or HTTP/3) and cools the failed primary down.
10. DoH reuses persistent HTTP/1.1 connections from a bounded per-endpoint
    pool. All DoH traffic is carried over tunnel TCP.

## Notes

- `nativetun` requires root/administrator privileges; Windows also needs
  `wintun.dll` beside the executable.
- The L4 proxy modes use direct HTTP/3 CONNECT streams and therefore do not
  accept `--http2`.
- Hooks fire on the native tunnel lifecycle, on the shared tunnel used by full
  proxy and port forwarding modes, and on each L4 CONNECT stream.

## Tests

The HTTP/2 handshake has an in-memory loopback test. Integration tests spin up a
local QUIC/HTTP/3 server, so they need no external network access:

```sh
cargo test
```
