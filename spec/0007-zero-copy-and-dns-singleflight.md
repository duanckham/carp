# Zero-Copy Transport Paths and DNS Singleflight

## Status

Implemented for L4 CONNECT streams, HTTP/3 and HTTP/2 inbound frames, batched
HTTP/3 writes, UDP packet construction and delivery, the userspace TCP packet
builder, HPACK/QPACK field borrowing, and the DoH resolver.

## Context

Three avoidable costs remained in the hot paths:

1. L4 CONNECT streams were converted to a `tokio::io::DuplexStream`. Every byte
   crossed an intermediate buffer and relay task even though both directions
   already had independent HTTP/3 stream halves.
2. Each outgoing HTTP/3 DATA frame allocated a buffer containing both the frame
   header and payload. Incoming QUIC datagrams also copied their payload after
   removing the MASQUE context prefix.
3. Concurrent lookups for the same DoH name independently created requests.
   A browser commonly issues several identical lookups at once, so a slow or
   filtered resolver could multiply latency and connection pressure. The
   positive-answer cache also had no entry-count bound.

## L4 Direct Stream Adapter

`TunnelStream` is now the common async stream returned by `TunnelClient`:

- `DuplexStream` remains for the userspace CONNECT-IP TCP path;
- `L4AsyncStream` directly adapts the split HTTP/3 read and write halves for
  L4 CONNECT.

The L4 adapter no longer routes through a duplex buffer. Reads forward
`Bytes` values from the HTTP/3 stream, and writes use a bounded high-water mark
with a FIFO writer task. Waker registration is followed by a condition
recheck, so a writer completion racing with registration cannot leave the
caller pending indefinitely. `poll_flush` and `poll_shutdown` follow the same
pattern.

`L4AsyncStream::write_bytes` accepts an owned `Bytes` and moves it through the
writer channel without the `AsyncWrite::poll_write` copy. The SOCKS5, HTTP
proxy, and port-forward relay paths use `relay_l4_stream`, which reads TCP into
a buffer from a process-wide, sharded `BufferPool` and converts it with
`Bytes::from_owner`. Pool acquisition only clears the logical length; it does
not zero the retained capacity, and `read_buf` fills the buffer directly.
Released buffers go to a small thread-local cache first and only fall back to
the mutex-protected sharded pool when that cache is full, so the steady-state
hot path avoids both allocation and shard locking. The buffer returns after
the last `Bytes` reference is released. The `AsyncWrite` implementation remains
available for generic callers and keeps the copy-on-write fallback.

The L4 writer collects up to 16 queued `Bytes` values and submits their HTTP/3
DATA frame headers and payloads with one `write_all_chunks` call. This removes
the per-message async scheduling round trip while preserving the FIFO order and
the bounded write high-water mark. The batch vector is reused across writer
iterations.

Both relay directions run concurrently. A single `select!` loop that performs
`read -> write` for both directions can deadlock when the write side applies
backpressure: the relay stops reading the direction that would drain the peer,
so neither side can make progress. `relay_l4_stream` splits the L4 stream and
the local TCP socket and joins the two directions, preserving the owned-`Bytes`
write path. The duplex path uses
`tokio::io::copy_bidirectional_with_sizes` with 32 KiB buffers.

## HTTP/3 and Datagram Copies

`H3Stream::send_bytes` and `H3WriteHalf::send_bytes` submit the DATA frame
header and payload as two chunks in one `write_all_chunks` call. Frame headers
come from a small pooled object cache and are built directly into a `BytesMut`
with `varint::put_buf`; no combined frame buffer or per-frame `Vec` header is
allocated. The payload remains an owned `Bytes`.
`H3Stream::send_headers_and_data` coalesces a HEADERS frame and its initial
DATA frame into one chunk batch.
`H3WriteHalf::send_data_batch` extends the same idea to a batch of DATA frames,
and the L4 writer uses it for queued traffic.

Inbound HTTP/3 framing uses a `FrameBuffer` backed by `VecDeque<Bytes>`. A
frame fully contained in one QUIC chunk is returned with `Bytes::split_to`, so
the payload points into the Quinn receive buffer. A small frame (at most 4 KiB)
that would otherwise pin a chunk larger than 32 KiB is copied instead, trading
a bounded copy for releasing the large receive allocation earlier. Only a
frame that spans chunks is reassembled, using a buffer from a process-wide
8 KiB pool. Zero-length payloads do not allocate. Remaining frames in the same
chunk stay queued for the next read. Header and unknown frame payloads use the
same path, so QPACK blocks are also sliced rather than copied.

HTTP/2 follows the same ownership model. DATAGRAM capsule channels carry
`Bytes`, frame payloads and END_HEADERS header blocks are `Bytes`, and early
data is accumulated in a `BytesMut` that is frozen once. The capsule parser
has a zero-copy `decode_bytes` fast path for data that already has a full
capsule, falling back to `decode_owned` only when bytes must remain buffered
across reads. `read_frame` acquires a pooled frame buffer and fills it with
`read_buf`; the buffer returns to the pool when the parsed frame is released.
The H2 DATAGRAM capsule keeps the required context-ID varint and builds it in
one allocation with `capsule::encode_parts`.

The HTTP/2 writer drains the command channel, coalesces all pending control
frames into one buffer, and plans up to 256 KiB of DATA frames per batch. One
vectored write emits the control buffer plus every DATA frame header and
payload, followed by one flush. Partial vectored writes are advanced
explicitly, so transports whose `AsyncWrite` implementation only consumes the
first slice still make progress. The command, DATA-plan, and `IoSlice` vectors
are reused across writer iterations.

HTTP/2 HPACK field decoding now uses `Cow<'a, str>` just like QPACK and invokes
a callback for each decoded field. Non-Huffman literal names and values borrow
the header block directly; static table entries are borrowed from the static
table; only Huffman-decoded strings and dynamic-table lookups allocate.
Production response handling no longer builds a per-header-block `Vec`; the
caller inspects fields as they are decoded. A test-only helper still collects
fields for assertions. This removes both the per-field `String` allocation and
the field-vector allocation from ordinary response headers.

MASQUE datagram receive paths return `Bytes`. `strip_datagram_prefix` validates
the two varints and returns a `slice` of the original datagram, preserving
ownership of the QUIC receive buffer without copying the packet.

UDP handling keeps an unfragmented packet as `Bytes`. The SOCKS5 UDP flow
channel and subscriber receivers carry `Bytes`, and the receive loop slices the
payload out of the original packet instead of calling `to_vec`. IPv4 and IPv6
fragment checks run before the userspace reassembly code; only an actual
fragment is copied into the reassembly table. Reassembled packets are converted
back to `Bytes` once after reconstruction.

Outgoing IPv4 and IPv6 packets, and every fragment, are built in a pooled
packet buffer. UDP checksums use `checksum_parts` over the pseudo-header
fields, the UDP header, and the payload, avoiding a temporary pseudo-header
`Vec`. Reassembly also uses the packet pool rather than allocating a fresh
`BytesMut`, and stores fragment payloads as `Bytes` slices of the received
datagram. A small fragment (at most 4 KiB) carried in a datagram larger than
32 KiB is copied out instead of retaining the whole backing allocation, using
the same threshold policy as HTTP/3 frame extraction. Each reassembly set
tracks `have_bytes` incrementally, so fragment admission no longer sums every
stored fragment on each packet.

## Userspace TCP Packet Buffers

The userspace CONNECT-IP TCP stack builds every segment through a global
`BufferPool` of 2 KiB buffers. `build_tcp_segment` and
`build_tcp_segment_with_sack` return `Bytes` backed by a pooled allocation, so
the packet reaches the tunnel writer without an intermediate `Vec` copy.

The local TCP read path uses a separate shared pool of 16 KiB buffers and
`AsyncReadExt::read_buf`. The resulting `Bytes` is sent to the forwarder
without the former `buffer[..n].to_vec()` copy. Parsed segment payloads are
slices of the received packet, and in-order or out-of-order payloads are moved
into the local delivery path instead of being cloned.

`SentSegment` stores the packet as `Bytes`. Retransmission, window probing, and
reset generation clone the `Bytes` handle instead of copying the segment.
Buffers return to the pool when the last reference drops, keeping allocation
churn low for high-frequency ACK and data traffic. Unacknowledged segments are
indexed by an extended sequence number in a `BTreeMap`, so SYN/data/FIN lookup,
ACK trimming, and first-missing retransmission do not scan the flight queue.
SACK intervals are merged and ordered before use; the SACK-guided retransmit
path jumps over acknowledged ranges instead of iterating every in-flight
segment.

`Connection` maintains `queued_bytes` as data enters and leaves the send
queue, so the transmit loop no longer sums every queued `Bytes` on each
iteration. The out-of-order receive cache is a sequence-indexed `HashMap`
instead of a linear vector, with a separate `out_of_order_bytes` counter.
Duplicate detection, contiguous draining, and SACK block generation no longer
scan the whole queue.

## DNS Singleflight, Negative Cache, Stale Revalidation, and Failover

DoH resolution is keyed by the lower-cased name with a trailing dot removed.
The first caller becomes the leader and performs the HTTP/1.1 DoH lookup over
tunnel TCP. Later callers with the same key register a `oneshot` receiver and
await the leader's result.

The leader writes a successful or negative answer to the cache before
completing the flight. DNS `NXDOMAIN` and empty `NOERROR` answers are cached
for 30 seconds, so repeated failures do not immediately retry a filtered
resolver. All waiters receive the same address list or the leader's error. A
leader future cancelled at an await point removes the in-flight entry and
notifies waiters, so a cancelled request cannot leave permanent state behind.

Fresh positive answers are returned directly. After their TTL expires, they
remain usable for a five-minute stale window while one background refresh runs
for that key; callers return the stale address immediately instead of waiting
for the network. Negative entries are never served stale. The cache is capped
at 4096 names. Inserts first remove entries past their stale window. When a new
key would exceed the limit, the entry with the earliest expiration is evicted.
Replacing an existing key does not evict another entry.

Local DNS and in-tunnel DNS now race all configured servers concurrently rather
than trying them one at a time. Each server still queries A and AAAA in
parallel with a short family grace period; the first non-empty answer wins and
the remaining server futures are cancelled, so a silent first resolver no
longer delays failover to a healthy candidate.

DoH endpoint candidates are raced concurrently, and each endpoint now carries
independent health state. A failed endpoint enters a 2-second, 5-second,
15-second, then 30-second cooldown before it is tried again; a successful
answer clears the state. Other healthy endpoints continue to serve queries
during the cooldown instead of every lookup retrying a blocked address.

When a DoH endpoint answers both A and AAAA queries with the same transport
error, the duplicate messages are collapsed so one failure is reported once.
The DoH resolver also has a hedged in-tunnel DNS fallback. If DoH has not
produced an answer after 750 ms, the configured DNS servers are queried over
the CONNECT-IP tunnel in parallel. The first valid answer wins, while DoH
remains the primary path when it is healthy. Fallback answers use a 60-second
TTL so they do not override a later successful DoH response for long.

## Testing

- The L4 local suite covers SOCKS5, HTTP CONNECT, and forward proxying over the
  direct stream adapter, including owned-`Bytes` writes.
- A 2 MiB echo test exercises L4 backpressure and fragmentation across many
  HTTP/3 DATA frames.
- A 2 MiB SOCKS5 echo test exercises the production bidirectional relay path,
  covering both the local-to-remote and remote-to-local directions at once.
- HTTP/3 frame buffer tests verify single-chunk slicing preserves the original
  allocation, cross-chunk frames are reassembled, small frames copy out of
  large chunks, consecutive frames in one chunk are parsed without loss, and
  HEADERS plus DATA chunks can be parsed from one batch.
- QPACK and HPACK tests verify non-Huffman fields borrow the field section,
  and HTTP/2 capsule tests verify the context-ID prefix and zero-copy payload
  slice. A shared mock verifies that control and multiple DATA frames are
  emitted with one HTTP/2 write and one flush, and a partial-write mock
  verifies vectored progress.
- UDP tests verify pooled packet construction, fragment round trips, and that
  parsed payloads point into the original packet. Fragments embedded in large
  backing allocations are verified to copy out in both IPv4 and IPv6.
- Unit tests cover datagram prefix slicing, DNS singleflight sharing and
  cancellation, positive/negative cache entries, stale eligibility, cache
  capacity eviction, and concurrent local-DNS server failover.
- UDP parser tests verify the payload slice points into the original datagram.
- TCP packet pool tests verify a completed segment returns its buffer for
  reuse, parser tests verify the payload slice points into the packet, and
  queue tests verify `queued_bytes`, sequence-indexed out-of-order state,
  extended sequence ordering across wraparound, and SACK-guided retransmission.
- UDP reassembly tests verify incremental `have_bytes` accounting for both IPv4
  and IPv6.
- H3 local test servers keep a persistent stream buffer so frame boundaries
  remain correct when QUIC coalesces multiple frames into one read.

## Non-Goals

- Replacing the userspace CONNECT-IP TCP stack.
- QUIC GSO/GRO or kernel TUN integration.
- Sharing DNS cache or in-flight state across independent resolver instances.
