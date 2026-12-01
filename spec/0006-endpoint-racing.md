# Endpoint Racing and Transport Fallback

## Status

Implemented for the full-stack proxy modes, `portfw`, and `nativetun`.

## Context

The enrolled configuration contains separate IPv4 and IPv6 endpoints and
separate endpoints for HTTP/2 and HTTP/3. A single hard-coded address makes the
client vulnerable to one family, one port, or one transport being blocked. The
client should use the first endpoint that completes a MASQUE handshake and
remember when a transport is unhealthy.

## Design

### Endpoint candidates

`Config::endpoint_candidates` builds an ordered, deduplicated list:

1. the requested address family;
2. the other address family, when configured;
3. the same two endpoints on port 500 when the requested port is 443.

HTTP/2 mode uses `endpoint_h2_v4` and `endpoint_h2_v6`; HTTP/3 mode uses
`endpoint_v4` and `endpoint_v6`. The requested family is tried first, so
`--ipv6` still prefers IPv6, but a working IPv4 path can rescue an IPv6 failure.

### Racing

`IpConnection::dial_with_mode_multi` starts all candidates concurrently and
returns the first successful MASQUE handshake. Losers are dropped and their
connections are closed. The selected endpoint is logged.

The same endpoint list is stored in `Link` and used by the CONNECT-IP network,
the UDP tunnel, port forwarding, and the native TUN tunnel. Reconnects therefore
race again instead of pinning the first address forever.

### Transport fallback

`IpConnection::dial_with_fallback` first races the configured transport. If
every endpoint fails or the whole race exceeds the transport timeout (10
seconds for HTTP/2, 5 seconds for HTTP/3), it races the other transport:

- HTTP/2 primary falls back to HTTP/3;
- HTTP/3 primary falls back to HTTP/2.

The fallback uses the same SNI and credentials. A successful fallback keeps the
existing UDP and TCP behavior because both transports implement the same
CONNECT-IP or CONNECT interface.

### Cooldown

`TransportHealth` is shared by the TCP network and the UDP tunnel through the
cloned `Link`. A primary failure starts a 5/15/60 second cooldown. During
cooldown, new dials go straight to the fallback transport. The next dial after
cooldown probes the primary again; success resets the failure count.

## Testing

- Unit tests cover endpoint ordering and deduplication.
- Unit tests cover transport cooldown progression and reset.
- A live test uses an unreachable primary endpoint and verifies that the
  fallback transport still establishes a working tunnel.
