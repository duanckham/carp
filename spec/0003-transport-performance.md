# Transport Performance

## Status

Implemented in the userspace TCP, DoH, and HTTP/2 transport paths. Connection
pooling and endpoint racing are specified separately in
`0005-doh-connection-reuse.md` and `0006-endpoint-racing.md`. Direct L4 stream
adaptation, HTTP/3 zero-copy receive paths, DNS singleflight, and cache bounds
are specified in `0007-zero-copy-and-dns-singleflight.md`.

## Context

The full proxy modes carry traffic through a userspace TCP stack over the
CONNECT-IP tunnel. The initial implementation used a fixed retransmission
timeout, cumulative acknowledgements only, and a small fixed receive window.
Those choices are correct for a prototype but leave substantial performance on
the table, especially on long-distance or lossy paths.

DoH also created a fresh userspace TCP connection and TLS handshake for every
query and waited for every concurrent A, AAAA, and resolver-endpoint attempt to
finish. A single slow fallback endpoint could therefore add seconds to an
otherwise successful lookup.

The HTTP/2 writer flushed the transport after every DATA frame. Large transfers
therefore paid unnecessary syscall and TLS-record overhead.

## Goals

- Size the userspace TCP receive window for a high bandwidth-delay product.
- Estimate RTT and RTO from successful acknowledgements.
- Recover from isolated loss with fast retransmit instead of waiting for RTO.
- Negotiate and use TCP SACK so duplicate acknowledgements identify the hole.
- Return the first successful DoH result without waiting for unrelated
  fallback attempts.
- Cache positive DoH answers for their DNS TTL, bounded to a short maximum.
- Flush HTTP/2 in batches rather than once per frame.

## Non-Goals

- Replacing the userspace stack with `smoltcp` or a kernel TUN path.
- Per-connection forwarding actors or multi-core packet scheduling.
- A persistent DoH connection pool or DoH over HTTP/2/3; see
  `0005-doh-connection-reuse.md`.
- Changing Cloudflare endpoint discovery or the SNI policy; endpoint racing is
  covered by `0006-endpoint-racing.md`.

## Userspace TCP

The receive window is 4 MiB with a window-scale shift of 7. SYN and SYN/ACK
segments advertise MSS, window scale, and SACK-permitted options. Window
scaling applies to later segments as required by RFC 7323.

The sender starts with a 64-segment initial congestion window, capped at 32
MiB. It uses slow start below `ssthresh` and congestion avoidance above it.
The send window is the minimum of the peer-advertised window and the congestion
window.

An RTT estimator maintains smoothed RTT and RTT variance. Successful
acknowledgements of an unretransmitted segment update the estimate; Karn's
algorithm excludes ambiguous samples. The base RTO is clamped to 200 ms through
8 s; backed-off RTO is capped at 30 s.

Three duplicate acknowledgements enter Reno fast recovery. SACK blocks carry
out-of-order receive ranges to the peer. On the send side, the first
unacknowledged segment not fully covered by SACK is retransmitted, avoiding a
blind retransmission of data the peer already has.

### Stack choice

The userspace stack is kept for the CONNECT-IP fallback path. `nativetun`
already provides the kernel TCP path, which is the higher-performance option
when the host can create a TUN device and route traffic through it.

`smoltcp` is fetchable from crates.io, but replacing this stack with it is not
a drop-in performance win: it would add a large interface/socket integration
layer, and the current stack already implements the high-value pieces for this
tunnel (large windows, RTT/RTO estimation, SACK, fast retransmit). The L4
hybrid path removes the userspace TCP stack entirely for healthy TCP flows.

## DoH

DoH queries run concurrently at two levels:

1. A and AAAA queries are issued together. The resolver takes the first
   successful non-empty answer and waits only a short grace period for the
   other family.
2. `1.1.1.1` and `1.0.0.1` are raced. A successful answer returns immediately;
   a failed attempt does not block the other endpoint.

Positive answers are cached by lower-cased name. The cache lifetime is the
minimum TTL among address records, capped at 300 seconds. Zero-TTL answers are
not cached. Negative answers are not cached.

## HTTP/2

The HTTP/2 writer appends frames to the transport and flushes once per command
batch, immediately before waiting for more work. Flow control and frame size
limits are unchanged.

## Testing

- Unit tests cover SYN option negotiation, SACK parsing, RTT/RTO updates,
  timeout backoff, fast retransmit, and SACK-guided retransmission.
- DoH parser tests cover TTL extraction and cache bounds.
- Existing HTTP/2 echo tests continue to exercise flow control and framing.
- A live SOCKS smoke test checks end-to-end connectivity and Cloudflare
  `warp=on` output.
