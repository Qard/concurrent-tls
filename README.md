# concurrent-tls

Full-duplex, fiber- and thread-safe TLS sockets for Crystal (`>= 1.22.0`) over OpenSSL memory BIOs (`BIO_s_mem`).

## Why `concurrent-tls`?

Crystal’s standard library `OpenSSL::SSL::Socket` attaches a blocking socket BIO directly to OpenSSL’s `SSL*` struct. Because OpenSSL does not permit concurrent `SSL_read` and `SSL_write` calls on the same `SSL*`—even while one side is blocked waiting on the network—multiplexed protocols (where a reader fiber waits for push events/replies while other fibers concurrently write requests, especially across OS threads under `-Dexecution_context`) corrupt OpenSSL state or deadlock.

`ConcurrentTLS::Socket` solves this by keeping OpenSSL strictly in memory:

- **Decoupled memory BIOs (`BIO_s_mem`):** OpenSSL never blocks on socket I/O. `@ssl_mutex` (`Sync::Mutex`) is held only for fast in-memory crypto/record framing, while `@socket.read` and `@socket.write` run outside it.
- **Minimal locking & zero per-op allocations:** Single `@ssl_mutex` acquisition per read and per write, serialized outbound record flushes via `@write_mutex`, and pre-allocated 64 KiB read/write record buffers.
- **Hostname & IP verification + SNI:** Passing `hostname` to `ConcurrentTLS::Socket.client` automatically sends SNI and verifies the server certificate against that DNS name or IP address.
- **Safe non-blocking `close`:** Never hangs waiting on a peer `SSL_shutdown` or races active writers, and honors `sync_close?`.
- **Standard inspection & socket helpers:** Exposes `alpn_protocol`, `hostname`, `cipher`, `tls_version`, `peer_certificate`, `local_address`, `remote_address`, `read_timeout`, and `write_timeout`.
- **Thread-local OpenSSL error isolation:** Drains OpenSSL’s thread-local error queue under `@ssl_mutex` before every call.

## Installation

Add `concurrent-tls` to your `shard.yml`:

```yaml
dependencies:
  concurrent-tls:
    github: Qard/concurrent-tls
    version: ~> 1.0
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
      ConcurrentTLS::Socket.server(raw, server_ctx) do |tls|
        # Safe to read in one fiber while writing from others concurrently
        IO.copy(tls, tls)
      end
    end
  end
end

# Client side (pass `hostname` to enable SNI + certificate verification)
client_ctx = OpenSSL::SSL::Context::Client.new
client_ctx.ca_certificates = "ca.crt"

raw = TCPSocket.new("127.0.0.1", 8443)
ConcurrentTLS::Socket.client(raw, client_ctx, "127.0.0.1") do |tls|
  tls << "hello\n"
  tls.flush
  puts tls.gets          # => "hello"
  puts tls.tls_version   # => "TLSv1.3"
  puts tls.cipher
end
```

### Controlling underlying socket lifecycle

By default, `sync_close` is `true`, so closing the `ConcurrentTLS::Socket` closes the wrapped `::Socket` as well. Pass `sync_close: false` if you manage the underlying socket separately:

```crystal
tls = ConcurrentTLS::Socket.client(raw, client_ctx, "127.0.0.1", sync_close: false)
tls.close
# `raw` remains open
```

### Opt-in `-Dexecution_context` plaintext `::Socket` extension

Under Crystal’s `-Dexecution_context` multi-threaded runtime, concurrent reads and writes on the same `::Socket` from different OS threads can occasionally raise `"Can't transfer fd=..."` when a socket waits on both read and write readiness at once.

If your application shares `::Socket` instances full-duplex across threads, you can optionally require:

```crystal
require "concurrent-tls/socket_ext"
```

> **Note:** `concurrent-tls/socket_ext` is opt-in and not required by `require "concurrent-tls"`. When required under `-Dexecution_context`, it reopens `::Socket#unbuffered_read` and `::Socket#unbuffered_write` process-wide to retry `"Can't transfer fd=..."` errors with short exponential backoff while respecting `read_timeout` and `write_timeout`.

## License

MIT — see [LICENSE](LICENSE).
