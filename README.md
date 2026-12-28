# concurrent-tls

Full-duplex, fiber- and thread-safe TLS sockets for Crystal (`>= 1.22.0`) over OpenSSL memory BIOs (`BIO_s_mem`).

## Why `concurrent-tls`?

Crystal’s standard library `OpenSSL::SSL::Socket` attaches a blocking socket BIO directly to OpenSSL’s `SSL*` struct. Because OpenSSL does not permit concurrent `SSL_read` and `SSL_write` calls on the same `SSL*`—even while one side is blocked waiting on the network—multiplexed protocols (where a reader fiber waits for push events/replies while other fibers concurrently write requests, especially across OS threads under `-Dexecution_context`) corrupt OpenSSL state or deadlock.

`ConcurrentTLS::Socket` solves this by keeping OpenSSL strictly in memory:

- **Decoupled memory BIOs (`BIO_s_mem`):** OpenSSL never blocks on socket I/O. `@ssl_mutex` (`Sync::Mutex`) is held only for fast in-memory crypto/record framing, while `@socket.read` and `@socket.write` run outside it.
- **Minimal locking & zero per-op allocations:** Single `@ssl_mutex` acquisition per read and per write, serialized outbound record flushes via `@write_mutex`, and pre-allocated 64 KiB read/write record buffers.
- **Verify-by-default client TLS:** Always enables SNI and verifies the server certificate against the target DNS hostname or IP address.
- **Safe non-blocking `close`:** Never hangs waiting on a peer `SSL_shutdown` or races active writers.
- **Thread-local OpenSSL error isolation:** Drains OpenSSL’s thread-local error queue under `@ssl_mutex` before every call.
- **Opt-in `-Dexecution_context` TCP `Socket` extension:** `require "concurrent-tls/socket_ext"` also handles cross-thread `"Can't transfer fd=..."` retries on plaintext `::Socket`s under heavy full-duplex load.

## Installation

Add `concurrent-tls` to your `shard.yml`:

```yaml
dependencies:
  concurrent-tls:
    github: stephenbelanger/concurrent-tls
```

Then run `shards install`.

## Usage

```crystal
require "concurrent-tls"

# Server side
server_ctx = OpenSSL::SSL::Context::Server.new
server_ctx.certificate_chain = "server.crt"
server_ctx.private_key = "server.key"

tcp_server = TCPServer.new("127.0.0.1", 8443)
spawn do
  while raw = tcp_server.accept?
    spawn do
      tls = ConcurrentTLS::Socket.server(raw, server_ctx)
      # Safe to read in one fiber while writing from others concurrently
      IO.copy(tls, tls)
    ensure
      tls.try(&.close)
    end
  end
end

# Client side (verifies hostname/IP and sends SNI automatically)
client_ctx = OpenSSL::SSL::Context::Client.new
client_ctx.ca_certificates = "ca.crt"

raw = TCPSocket.new("127.0.0.1", 8443)
tls = ConcurrentTLS::Socket.client(raw, client_ctx, "127.0.0.1")
tls << "hello\n"
tls.flush
puts tls.gets # => "hello"
tls.close
```

For full-duplex plaintext TCP sockets under `-Dexecution_context`, optionally require:

```crystal
require "concurrent-tls/socket_ext"
```

## License

MIT — see [LICENSE](LICENSE).
