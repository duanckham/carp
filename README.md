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

The build uses only crates available in the local Cargo cache. To run tests that
open loopback sockets:

```sh
cargo test
```

## Register

```sh
./target/release/carp register --accept-tos
```

This writes `config.json` with the device key, WARP endpoints, assigned tunnel
addresses, and access token. Re-run `enroll` if the key needs to be replaced:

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

SOCKS5 with TCP and UDP ASSOCIATE:

```sh
carp socks --bind 127.0.0.1 --port 1080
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

### DNS

The full `socks` and `http-proxy` modes resolve names inside the tunnel by
default. Queries to port 53 use CONNECT-IP UDP; other resolver ports use a TCP
stream, with DNS-over-TLS when the configured port is 853. Use `-l` to resolve
locally instead:

```sh
carp socks -l
carp socks -l --system-dns
```

Use `-d` to choose resolvers for in-tunnel DNS (`IP` or `IP:PORT`). With
`-l`, `-d` is queried locally over UDP; `--system-dns` selects the operating
system resolver instead.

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
| `-P, --connect-port` | MASQUE port, default 443 |
| `-6, --ipv6` | Use the IPv6 endpoint |
| `-s, --sni-address` | TLS server name for the IP tunnel |
| `-k, --keepalive-period` | QUIC keepalive, default 30s |
| `-i, --initial-packet-size` | Custom initial MTU |
| `-r, --reconnect-delay` | Delay between reconnect attempts |
| `--udp-timeout` | Idle timeout for SOCKS UDP flows, default 60s; `0` disables expiry |
| `-F, --no-tunnel-ipv4` | Disable the tunnel's IPv4 address for IP-stack traffic |
| `-S, --no-tunnel-ipv6` | Disable the tunnel's IPv6 address for IP-stack traffic |
| `-l, --local-dns` | Resolve proxy targets on the host instead of in the tunnel |
| `--system-dns` | With `-l`, use the OS resolver instead of `-d` |
| `--http2` | Use TCP/HTTP/2 CONNECT-IP for full proxy, port forwarding, and TUN modes |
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
4. HTTP/2 mode carries context ID 0 and each IP packet in a `DATAGRAM` capsule.
   The control API and HTTP/2 connection can traverse an environment-configured
   `HTTPS_PROXY`, with `NO_PROXY` exclusions.
5. Full proxy and port forwarding modes run a userspace TCP stack over the IP
   tunnel. It performs active and passive handshakes, tracks acknowledgements
   and windows, adopts the peer's MSS, retransmits unacknowledged segments,
   probes zero windows, and handles half-closes.
6. TCP-only L4 modes open one HTTP/3 CONNECT stream per connection to
   `consumer-masque-proxy.cloudflareclient.com`.
7. SOCKS5 UDP builds real IPv4/IPv6 UDP packets and sends them through the
   CONNECT-IP tunnel. Each subscription uses a distinct source port so separate
   associations do not share replies. Oversized packets are fragmented;
   inbound fragments are reassembled with bounded state.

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
