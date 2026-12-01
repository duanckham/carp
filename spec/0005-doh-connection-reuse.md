# DoH Connection Reuse

## Status

Implemented. The HTTP/1.1 DoH pool is used for all DoH lookups, always over
TCP through the MASQUE tunnel.

## Context

The original DoH implementation opened a new userspace TCP stream and completed
a fresh TLS handshake for every DNS query. A, AAAA, and resolver-endpoint races
multiplied that cost. DNS is latency-sensitive and is on the critical path of
every SOCKS connection that uses a hostname.

## Design

### HTTP/1.1 pool

DoH connections are persistent HTTP/1.1 connections with a bounded,
per-endpoint idle pool:

- at most 4 idle connections;
- 90 second idle lifetime;
- at most 8 concurrent queries;
- one response is read at a time from each connection;
- `Content-Length` and chunked responses are supported;
- a connection is returned to the pool only when the response is reusable;
- a failed pooled request is retried once on a fresh connection.

The pool serializes no queries on a shared connection. Concurrent queries check
out separate connections and return them when the response body is complete.

## Testing

- Unit tests cover keep-alive response framing, chunked responses, connection
  close handling, TTL caching, and resolver races.
- A live smoke test exercises the HTTP/1.1 pool with repeated lookups.
