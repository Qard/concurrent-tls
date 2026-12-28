# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-28

### Added
- `ConcurrentTLS::Socket`: full-duplex, fiber- and thread-safe TLS `IO` backed by OpenSSL memory BIOs (`BIO_s_mem`) and `Sync::Mutex`, compatible with Crystal's `-Dexecution_context` multi-threaded runtime.
- `ConcurrentTLS::Socket.client` and `ConcurrentTLS::Socket.server` constructors with block forms, optional `sync_close` control, and automatic SNI + DNS/IP hostname verification.
- Inspection and socket-forwarding helpers matching `OpenSSL::SSL::Socket`: `alpn_protocol`, `hostname`, `cipher`, `tls_version`, `peer_certificate`, `local_address`, `remote_address`, `read_timeout`, `read_timeout=`, `write_timeout`, and `write_timeout=`.
- Safe non-blocking `close` that never deadlocks blocked readers or races active writers.
- TLS 1.2 renegotiation support during concurrent writes (`SSL_ERROR_WANT_READ`).
- Opt-in `concurrent-tls/socket_ext` extension for cross-thread `"Can't transfer fd=..."` retry handling on `::Socket` under `-Dexecution_context`.
