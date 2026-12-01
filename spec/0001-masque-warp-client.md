# MASQUE WARP Client

## Status

Implemented in `src/`. This document describes the design that the code follows.

## Context

Cloudflare WARP exposes two consumer MASQUE surfaces:

- an IP tunnel at `consumer-masque.cloudflareclient.com`, using the
  non-standard `cf-connect-ip` protocol identifier;
- an L4 TCP proxy at `consumer-masque-proxy.cloudflareclient.com`, using plain
  HTTP/3 CONNECT.

Device registration and key enrollment use the `api.cloudflareclient.com`
endpoint with an Android-compatible request shape.

## Goals

- Register and enroll a P-256 key without third-party tooling.
- Open the Cloudflare IP tunnel and move raw IP packets over QUIC datagrams.
- Support the same IP tunnel over a TCP/HTTP/2 CONNECT stream.
- Expose the tunnel as a Linux TUN device or a Windows Wintun adapter.
- Provide SOCKS5, HTTP proxy, and bidirectional port forwarding modes.
- Carry full-proxy TCP connections over the IP tunnel with a userspace TCP
  stack.
- Support SOCKS5 UDP ASSOCIATE.
- Fragment and reassemble oversized IPv4 and IPv6 UDP packets.
- Keep DNS inside the tunnel by default for full proxy and port forwarding
  modes.
- Expire idle UDP flows so long-running proxies do not grow without bound.
- Work offline with the locally cached Rust dependency set.

## Non-Goals

- TUN support on platforms other than Linux and Windows.

## Architecture

| Module | Responsibility |
|---|---|
| `varint` | QUIC variable-length integers |
| `qpack` | QPACK field-section encoding and decoding |
| `huffman` | Shared HPACK/QPACK Huffman string decoding |
| `h2` | Minimal HTTP/2 client, HPACK, flow control, and capsule transport |
| `h3` | HTTP/3 control streams, request streams, DATA frames, datagrams |
| `capsule` | RFC 9297 capsule framing and CONNECT-IP range capsules |
| `keys` | P-256 keys, self-signed certificate, TLS pinning |
| `cloudflare` | Registration, enrollment, account and licence APIs |
| `http1` | Minimal HTTPS/1.1 client for the control API |
| `egress` | Direct and environment-proxy TLS connection setup |
| `masque` | CONNECT-IP client, L4 CONNECT streams, reconnectable proxy |
| `tunnel` | Tunnel maintenance loop and reconnect policy |
| `tun` | Linux TUN and Windows Wintun devices plus packet transport |
| `tcp` | Userspace TCP over CONNECT-IP for active dials and remote listeners |
| `udp` | IPv4/IPv6 UDP packet construction and flow demultiplexing |
| `dns` | Plain DNS-over-TCP and DoH, always over MASQUE TCP streams |
| `socks5` | SOCKS5 CONNECT and UDP ASSOCIATE server |
| `http_proxy` | HTTP CONNECT and forward proxy |
| `portfw` | Local and remote TCP port forwarding |
| `cli` | Argument parsing and command wiring |

## Protocol Details

### HTTP/3

The client opens one control stream (type `0x00`), one QPACK encoder stream
(`0x02`), and one QPACK decoder stream (`0x03`). Settings advertise
`ENABLE_CONNECT_PROTOCOL`, `H3_DATAGRAM`, the legacy datagram setting
`0x276`, and a QPACK table capacity of zero. Request header blocks are encoded
as literal fields without indexing. Response header blocks are decoded using
the static table plus Huffman literals; peers cannot use the dynamic table
because the client advertises zero capacity.

The QUIC endpoint generates 20-byte source connection IDs, matching the
service's compatibility expectations.

### CONNECT-IP

The tunnel request uses:

```
:method    CONNECT
:protocol  cf-connect-ip
:scheme    https
:authority cloudflareaccess.com
:path      /
```

After a `200` response, IP packets travel as QUIC datagrams:

```
quarter-stream-id | context-id (0) | IP packet
```

Cloudflare does not advertise routes before traffic starts. Address assignment
and route advertisement capsules are parsed when present and otherwise ignored.
Address assignment values carry a request ID followed by IP-version, address,
and prefix-length tuples; route advertisements use the same tuples without a
request ID.

The HTTP/3 CONNECT-IP dial retries once when the transport fails with a QUIC
protocol violation, matching the backend's occasional incompatibility path.

### Userspace TCP

The full SOCKS, HTTP proxy, and port forwarding modes use a bounded userspace
TCP implementation rather than a local TUN device. Active connections send a
SYN, validate the SYN/ACK, and expose a duplex byte stream to the proxy. Remote
forwarding registers listeners on the assigned tunnel addresses, validates
incoming SYNs, and connects accepted streams to local TCP services.

The implementation maintains sequence and acknowledgement numbers, negotiated
peer MSS, a 4 MiB window-scaled receive window, SACK, RTT/RTO estimation,
congestion control, fast retransmit, bounded out-of-order queues, and FIN/RST
handling. Duplicate and overlapping segments are acknowledged at the current
receive sequence and out-of-order ranges are reported with SACK. Three duplicate
acknowledgements trigger fast retransmit, skipping ranges the peer has already
reported. Acknowledgement-only segments update the send window even when they
do not advance `snd_una`, and a zero-window connection is probed so a lost
window update cannot deadlock the stream. Gracefully closed connections are
removed without injecting an RST. Connections are scoped to one tunnel
generation; a lost tunnel closes pending and established streams, and the
maintenance loop dials a fresh connection. Payload and FIN arriving in the
handshake-completing segment are buffered until the local side is attached.

### HTTP/2 CONNECT-IP

The `--http2` path uses the `endpoint_h2_v4` or `endpoint_h2_v6` address over
TCP/TLS with ALPN `h2`. It is available for `nativetun`, full proxy modes, and
port forwarding. The client sends a CONNECT request stream with
`cf-connect-proto: cf-connect-ip` and `pq-enabled: false`. SETTINGS, PING, flow
control, and CONTINUATION frames are handled by a minimal HTTP/2 stack. IP
packets use `DATAGRAM` capsules (`0x00`) whose value starts directly with the
IP packet, matching Cloudflare's HTTP/2 CONNECT-IP framing, instead of HTTP/3
datagrams. HPACK state is retained across informational and final response
header blocks, and Huffman literals are decoded.

Re-enrollment preserves manually configured `endpoint_h2_v4` and
`endpoint_h2_v6` values while refreshing enrolled keys, endpoints, and tunnel
addresses.

The control API and HTTP/2 connection honor `HTTPS_PROXY`, `https_proxy`,
`NO_PROXY`, and `no_proxy`. HTTP and HTTPS proxies are supported; HTTPS proxies
are verified against the system roots before a CONNECT tunnel is established.
Proxy URL credentials are converted to a Basic `Proxy-Authorization` header.

### UDP Flows

Each UDP subscription owns a distinct local source port and flow entry, keyed
by the remote address and that source port. Inbound datagrams are delivered
only to the matching subscription, so independent SOCKS5 associations or DNS
queries to the same remote cannot observe each other's replies. SOCKS5 UDP
datagrams are additionally restricted to the control connection's source IP.
Idle flows and partially reassembled packet fragments are expired on a bounded
schedule.

When `portfw` registers remote (`-R`) listeners, it opens one short outbound
TCP probe through the tunnel. This primes Cloudflare's inbound routing so that
connections addressed to the assigned tunnel address are delivered.

### Half-Close Relaying

SOCKS, HTTP CONNECT, L4 CONNECT, and port forwarding relays keep each direction
open independently. An EOF in one direction shuts down only the matching write
half and continues draining the other direction, so trailing data is not
discarded when a peer performs a TCP half-close.

### L4 CONNECT

Each proxied TCP connection opens a new request stream with the URL form of
CONNECT (`:method`, `:scheme`, `:authority`, and `:path`). If the proxy rejects
that shape, the client retries with the RFC 9114 plain CONNECT form. Payload
bytes are carried in DATA frames.

### SOCKS5 UDP

UDP ASSOCIATE creates a local UDP relay socket. Each target address gets a flow
with a synthetic source port. Outbound payloads are wrapped in IPv4/IPv6 and UDP
headers, including checksums, and sent through the CONNECT-IP tunnel. Incoming
packets are demultiplexed by remote address and returned to the SOCKS client
with the standard UDP request header. Multiple SOCKS clients may subscribe to
the same remote flow; responses are fanned out to each subscriber. Flows expire
after the configured idle timeout. Oversized IPv4 and IPv6 packets are
fragmented for the tunnel MTU, and inbound fragments are reassembled with age,
count, and byte limits.

### DNS

Names are always resolved inside the tunnel over TCP. Queries to port 53 use
DNS-over-TCP, and port 853 selects DNS-over-TLS over the same tunnel TCP
stream. Port forwarding resolves `-L` target names the same way. There is no
host-side resolver or UDP/53 DNS path. Queries request A and AAAA records and
parse compressed answer names. Responses must match the query ID and carry a
successful response code before their answers are accepted.

The repeatable `--doh <URL>` option selects DNS over HTTPS, carried over tunnel
TCP. The default `socks` endpoints are `https://1.1.1.1/dns-query` and
`https://1.0.0.1/dns-query`. See `spec/0002-dns-over-https.md`.

## Configuration

The configuration file is JSON and mirrors the reference layout:

```json
{
  "private_key": "base64 SEC1 P-256 key",
  "endpoint_v4": "162.159.198.1",
  "endpoint_v6": "2606:4700::1",
  "endpoint_h2_v4": "162.159.198.2",
  "endpoint_h2_v6": "",
  "endpoint_pub_key": "PEM PKIX public key",
  "id": "device id",
  "access_token": "device token",
  "ipv4": "172.16.0.2",
  "ipv6": "2606:4700::2"
}
```

## Security

- TLS 1.3 with a client certificate whose key was enrolled on the device.
- Server certificates are pinned to the enrolled ECDSA public key by comparing
  the SubjectPublicKeyInfo, not the whole certificate.
- The configuration file, which contains the private key and access token, is
  written with mode `0600` on Unix.
- `--insecure` disables pinning and prints a warning.
- DNS always stays inside the tunnel and uses TCP; there is no local resolution
  path.

## Failure Handling

- The TUN loop reconnects after a tunnel loss and can wait for outbound
  activity before reconnecting.
- The userspace TCP network closes its streams when the tunnel is lost, then
  reconnects and accepts new dials or tunneled SYNs.
- The L4 proxy replaces a closed HTTP/3 connection and retries the request
  once. Each attempt has a 15-second connect deadline.
- The SOCKS UDP tunnel redials its CONNECT-IP connection after datagram loss.
- The HTTP/2 reader and writer close the CONNECT stream on protocol or transport
  failure and report loss to the maintenance loop.

## Testing

Local integration tests use an in-process QUIC server with the same HTTP/3
framing, so the client is exercised without external network access:

- HTTP/3 CONNECT-IP handshake, DATA echo, datagram echo;
- HTTP/2 handshake, settings exchange, and DATAGRAM capsule echo over an
  in-memory stream;
- proxy URL, `NO_PROXY` matching, and CONNECT response parsing;
- SOCKS5 CONNECT and HTTP CONNECT through HTTP/3;
- HTTP forward proxy through HTTP/3;
- chunked HTTP request bodies for the forward proxy;
- CONNECT-IP UDP round trips and SOCKS5 UDP ASSOCIATE;
- DNS-over-TLS through an L4 CONNECT stream;
- DNS-over-TCP through a tunnel TCP stream;
- userspace TCP handshakes, bidirectional payloads, retransmission, and FIN;
- remote forwarding listener binding and SYN validation;
- tunnel maintenance with a mock IP device.
