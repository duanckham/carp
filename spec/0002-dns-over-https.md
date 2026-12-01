# DNS over HTTPS for Proxy Modes

## Status

Implemented by the repeatable `--doh <URL>` option on proxy and
port-forwarding commands. It is enabled by default for the full `socks`
command. Persistent HTTP/1.1 connection reuse is specified in
`0005-doh-connection-reuse.md`.

## Context

Cloudflare's WARP client can run in `Traffic and DNS (HTTPS)` mode. In that
mode all device traffic is carried by the WARP tunnel and DNS queries are sent
with DNS over HTTPS (DoH) inside the same tunnel.

Plain DNS and DoH both use TCP through the MASQUE tunnel. No DNS path uses the
host resolver, host UDP, or a transport outside the tunnel.

## Goals

- Add DoH resolution to the proxy modes and `portfw`.
- Enable DoH by default for `socks`, while keeping it opt-in for `http-proxy`
  and `portfw`.
- Send every DoH connection over a TCP stream through the MASQUE tunnel.
- Keep the plain tunnel-TCP resolver available with `--no-doh`.
- Keep `--http2` independent: it selects the tunnel transport, while `--doh`
  selects the DNS transport.

## Non-Goals

- Host-side DNS resolution.
- DNS over UDP or DNS over HTTPS/3.

## Design

### CLI

Proxy modes and `portfw` accept repeatable `--doh <URL>` values. `socks`
enables DoH by default with `https://1.1.1.1/dns-query` and
`https://1.0.0.1/dns-query`; `--no-doh` selects plain DNS over tunnel TCP. The
other modes enable DoH only when at least one `--doh` value is supplied.

`-d, --dns` remains the plain DNS-over-TCP fallback and is also usable as the
bootstrap resolver for DoH URLs whose host is a name rather than an IP.
`--dns` never turns DoH off implicitly. DoH uses a 5 second default timeout;
`--dns-timeout` overrides it.

### Resolver

`DohDns` implements the same `resolve(name)` operation as `InTunnelDns`:

1. Build separate A and AAAA wire-format queries.
2. Dial the resolver endpoint through `TunnelClient`, which is always a TCP
   stream through MASQUE. Hostnames are first resolved through the plain
   tunnel-TCP resolver.
3. Perform TLS using the system root store and ALPN `http/1.1`.
4. POST the query to `/dns-query` with
   `Content-Type: application/dns-message` and
   `Accept: application/dns-message`.
5. Require an HTTP 200 response and validate the DNS response ID and response
   code before accepting addresses.

Each endpoint attempt is bounded by `--dns-timeout` (5 seconds by default for
DoH). A and AAAA run concurrently. The first non-empty family is returned after
a short grace window for the other family, so one slow query cannot stall a
successful lookup. Positive answers are cached by name for the minimum answer
TTL. Timeout errors report whether TCP connect, TLS handshake, or the HTTP
response timed out.

Completed HTTP/1.1 DoH connections return to a bounded per-endpoint idle pool.
Concurrent lookups check out separate connections; a failed pooled connection
is retried once on a fresh connection.

### Wiring

A resolver enum wraps either the existing in-tunnel resolver or `DohDns`.
SOCKS5, HTTP proxy, and local port forwarding use the same enum, so their name
lookup paths do not need mode-specific branches.

SOCKS5 UDP ASSOCIATE still creates a UDP CONNECT-IP connection because it
carries application UDP traffic; DNS never uses it.

## Failure Handling

- TLS, HTTP, timeout, and malformed DNS responses are reported per resolver
  attempt.
- A failed or empty A/AAAA branch does not prevent the other branch or endpoint
  from succeeding.
- A failed DoH lookup fails the proxied connect; the proxy does not silently
  fall back to host DNS.

## Testing

- Existing DNS response parsing tests cover the wire-format parser.
- Tests cover TTL extraction and positive-answer cache behavior.
- HTTP response parsing tests cover content-length and chunked DoH responses.
- A live smoke test uses a SOCKS5 request with a hostname and checks the
  Cloudflare trace output for `warp=on`.
