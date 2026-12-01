# Hybrid Transport

## Status

Implemented as an opt-in `--hybrid` mode for the full `socks` and
`http-proxy` commands.

## Context

The full SOCKS and HTTP proxy modes use a userspace TCP stack over the
CONNECT-IP tunnel. That path is required for UDP and for preserving a single
IP tunnel, but it pays userspace TCP congestion-control and packet-copy costs
on every TCP byte. Cloudflare also exposes an L4 CONNECT service that carries
TCP streams directly over HTTP/3, without the userspace TCP stack.

The L4 service can be unavailable or fail for an individual target. A hybrid
client should prefer L4 for TCP when it is healthy, keep CONNECT-IP for UDP and
DNS, and automatically fall back to the userspace path without making every
connection wait for a full L4 timeout.

## Design

### CLI

The full `socks` and `http-proxy` modes accept:

```text
--hybrid
--l4-sni-address <NAME>
--hybrid-timeout <TIME>
```

`--hybrid` is opt-in. The L4 SNI defaults to
`consumer-masque-proxy.cloudflareclient.com`. The L4 endpoint is the enrolled
H3 endpoint, independent of `--http2`, because the L4 service is an HTTP/3
CONNECT service. The default hybrid timeout is 2 seconds.

### Routing

TCP target dials go through L4 CONNECT while it is considered healthy. UDP
ASSOCIATE continues to use the CONNECT-IP UDP tunnel. All DNS uses tunnel TCP;
DoH uses the same TCP client and therefore follows the L4 path when L4 is
healthy, with TLS certificate validation unchanged.

If L4 fails or exceeds the hybrid timeout, the failing connection is retried
immediately through the CONNECT-IP userspace TCP client. The L4 client enters a
bounded cooldown (5 seconds, then 15 seconds, then 60 seconds). After cooldown,
the next TCP dial probes L4 again. A successful probe resets the failure count.

### State

`TunnelClient::Hybrid` stores the L4 proxy, the CONNECT-IP network, an atomic
failure count, and the next probe time. No lock is held across an await.
Concurrent dials during cooldown go directly to CONNECT-IP. The first dial
after cooldown claims the probe slot before awaiting the L4 connection, so a
burst of new TCP connections does not start a probe storm.

### Reconnection

The L4 proxy is created lazily. Its existing reconnect logic rebuilds the
HTTP/3 connection when a stream attempt fails. The hybrid layer invalidates the
current L4 connection on a hybrid timeout so the next probe does not reuse a
known-stalled transport.

## Failure Handling

- A failed or timed-out L4 dial falls back to CONNECT-IP for that dial.
- A successful L4 dial resets the cooldown.
- Cooldown prevents retry storms and keeps normal latency low while L4 is
  unavailable.
- L4 failures do not stop UDP, DNS, or already established CONNECT-IP streams.
- The L4 proxy uses empty hooks; full-stack lifecycle hooks remain attached to
  the CONNECT-IP network so a fallback does not fire duplicate connect and
  disconnect events.

## Testing

- Unit tests cover cooldown progression and the success reset.
- Existing SOCKS and HTTP proxy tests exercise the shared `TunnelClient` API.
- A live smoke test compares `--hybrid` TCP dials with direct CONNECT-IP and
  verifies UDP still uses CONNECT-IP.
