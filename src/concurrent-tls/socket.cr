require "sync"
require "openssl"
require "socket"

lib LibCrypto
  fun bio_s_mem = BIO_s_mem : BioMethod*
  fun bio_read = BIO_read(bio : Bio*, data : UInt8*, size : Int) : Int
  fun bio_write = BIO_write(bio : Bio*, data : UInt8*, size : Int) : Int
  fun bio_ctrl_pending = BIO_ctrl_pending(bio : Bio*) : LibC::SizeT
end

module ConcurrentTLS
  class Error < IO::Error
  end

  # A full-duplex TLS `IO` that one fiber can read while others write concurrently,
  # across any fibers or `-Dexecution_context` OS threads.
  #
  # OpenSSL `SSL*` objects are not safe for concurrent `SSL_read` and `SSL_write` calls,
  # even while one side is parked waiting on the network. `ConcurrentTLS::Socket` avoids
  # this by attaching OpenSSL to two in-memory BIOs (`BIO_s_mem`) so OpenSSL never blocks
  # on socket I/O:
  #
  # - `@ssl_mutex` (`Sync::Mutex`) is held strictly for fast in-memory OpenSSL calls and
  #   never across network reads/writes.
  # - `@write_mutex` (`Sync::Mutex`) serializes outbound record flushes so TLS sequence
  #   numbers never interleave on the wire.
  # - Pre-allocated read/write record buffers eliminate per-operation heap allocations.
  class Socket < IO
    include IO::Buffered

    alias Error = ConcurrentTLS::Error

    RECORDS        = 65_536
    WRITE_BUF_SIZE = RECORDS + 4_096
    CLOSE_LIMIT    = 1.second

    @incoming : LibCrypto::Bio*
    @outgoing : LibCrypto::Bio*
    # Guards all in-memory OpenSSL state (`@ssl`, `@incoming`, `@outgoing`).
    # Never held while blocking on `@socket`.
    @ssl_mutex = Sync::Mutex.new
    # Serializes outbound record draining so TLS records leave in exact sequence order.
    @write_mutex = Sync::Mutex.new
    @writers = Atomic(Int32).new(0)
    @closed = Atomic(Bool).new(false)
    @read_buf : Bytes
    @write_buf : Bytes

    # Connects as a TLS client. Always enables SNI and verifies the server certificate
    # against `hostname` (DNS name or IP address).
    def self.client(socket : ::Socket, context : OpenSSL::SSL::Context::Client, hostname : String) : Socket
      open(socket, context) do |ssl|
        LibSSL.ssl_ctrl(ssl, LibSSL::SSLCtrl::SET_TLSEXT_HOSTNAME, LibSSL::TLSExt::NAMETYPE_host_name, hostname.to_unsafe.as(Void*))
        param = LibSSL.ssl_get0_param(ssl)
        valid = if ::Socket::IPAddress.valid?(hostname)
                  LibCrypto.x509_verify_param_set1_ip_asc(param, hostname)
                else
                  LibCrypto.x509_verify_param_set1_host(param, hostname, 0)
                end
        raise Error.new("Can't verify certificates for #{hostname.inspect}") unless valid == 1
        -> { LibSSL.ssl_connect(ssl) }
      end
    end

    # Accepts a TLS client on `socket`.
    def self.server(socket : ::Socket, context : OpenSSL::SSL::Context::Server) : Socket
      open(socket, context) { |ssl| -> { LibSSL.ssl_accept(ssl) } }
    end

    private def self.open(socket, context, & : LibSSL::SSL -> (-> Int32)) : Socket
      ssl = LibSSL.ssl_new(context)
      raise Error.new("Can't create a TLS connection") unless ssl
      tls = new(socket, ssl, context)
      begin
        tls.handshake(yield ssl)
      rescue ex
        socket.close rescue nil
        raise ex
      end
      tls
    end

    protected def initialize(@socket : ::Socket, @ssl : LibSSL::SSL, @context : OpenSSL::SSL::Context)
      # Ownership of both memory BIOs transfers to `@ssl`.
      @incoming = LibCrypto.BIO_new(LibCrypto.bio_s_mem)
      @outgoing = LibCrypto.BIO_new(LibCrypto.bio_s_mem)
      LibSSL.ssl_set_bio(@ssl, @incoming, @outgoing)
      # Write complete TLS records immediately without double-buffering in `@socket`.
      @socket.sync = true
      @read_buf = Bytes.new(RECORDS)
      @write_buf = Bytes.new(WRITE_BUF_SIZE)
    end

    def finalize
      LibSSL.ssl_free(@ssl)
    end

    protected def handshake(step : -> Int32) : Nil
      until attempt("handshake", &step)
        raise Error.new("The connection was closed during the TLS handshake") unless receive
      end
      send_pending
    rescue ex
      # Flush any TLS alert so the peer learns why the handshake failed.
      send_pending rescue nil
      raise ex
    end

    def unbuffered_read(slice : Bytes) : Int32
      return 0 if slice.empty?
      loop do
        ended = false
        produced_outgoing = false
        count = @ssl_mutex.synchronize do
          clear_errors
          before = LibCrypto.bio_ctrl_pending(@outgoing)
          result = LibSSL.ssl_read(@ssl, slice, Math.min(slice.size, Int32::MAX))
          produced_outgoing = LibCrypto.bio_ctrl_pending(@outgoing) > before
          if result > 0
            result
          else
            err = LibSSL.ssl_get_error(@ssl, result)
            if err.zero_return?
              ended = true
              0
            elsif err.want_read?
              nil
            else
              raise Error.new("TLS read failed: #{OpenSSL::SSL::Error.new(@ssl, result).message}")
            end
          end
        end

        if produced_outgoing
          # Never block the reader fiber on `@write_mutex` while an active writer may be
          # waiting for the peer's reader (avoids full-duplex TCP buffer deadlocks).
          if @writers.get(:acquire) > 0
            spawn { send_pending rescue nil }
          else
            send_pending
          end
        end
        return 0 if ended
        return count if count
        return 0 unless receive
      end
    end

    def unbuffered_write(slice : Bytes) : Nil
      raise IO::Error.new("Closed stream") if closed?
      @writers.add(1, :relaxed)
      begin
        @write_mutex.synchronize do
          until slice.empty?
            part = slice[0, Math.min(slice.size, RECORDS)]
            written, more = @ssl_mutex.synchronize do
              clear_errors
              result = LibSSL.ssl_write(@ssl, part, part.size)
              unless result > 0
                raise Error.new("TLS write failed: #{OpenSSL::SSL::Error.new(@ssl, result).message}")
              end
              drain_chunk_unlocked
            end
            @socket.write(@write_buf[0, written]) if written > 0
            drain_remaining if more
            slice += part.size
          end
        end
      ensure
        @writers.sub(1, :relaxed)
      end
    end

    def unbuffered_flush : Nil
    end

    def unbuffered_rewind : Nil
      raise IO::Error.new("Can't rewind a connection")
    end

    def closed? : Bool
      @closed.get(:acquire)
    end

    # Closes the TLS connection immediately without blocking on the peer or active writers.
    def close : Nil
      return if @closed.swap(true, :acquire_release)
      if @writers.get(:acquire) == 0
        @socket.write_timeout = CLOSE_LIMIT
        has_outgoing = @ssl_mutex.synchronize do
          clear_errors
          LibSSL.ssl_shutdown(@ssl)
          clear_errors
          LibCrypto.bio_ctrl_pending(@outgoing) > 0
        end
        send_pending if has_outgoing rescue nil
      end
    ensure
      @socket.close
    end

    def unbuffered_close : Nil
      close
    end

    # Runs a handshake step under `@ssl_mutex` and flushes any produced records.
    # Returns nil if OpenSSL needs more bytes from the peer first.
    private def attempt(action : String, & : -> Int32) : Int32?
      has_outgoing = false
      outcome = @ssl_mutex.synchronize do
        clear_errors
        result = yield
        has_outgoing = LibCrypto.bio_ctrl_pending(@outgoing) > 0
        if result > 0
          result
        elsif LibSSL.ssl_get_error(@ssl, result).want_read?
          nil
        else
          raise Error.new("TLS #{action} failed: #{OpenSSL::SSL::Error.new(@ssl, result).message}")
        end
      end
      send_pending if has_outgoing
      outcome
    end

    # OpenSSL's error queue is thread-local and may contain stale errors from other connections.
    @[AlwaysInline]
    private def clear_errors : Nil
      while LibCrypto.err_get_error != 0
      end
    end

    # Reads ciphertext from `@socket` outside `@ssl_mutex`, then feeds it into `@incoming`.
    # Returns false once the peer closes the connection.
    private def receive : Bool
      count = @socket.read(@read_buf)
      return false if count == 0
      @ssl_mutex.synchronize { LibCrypto.bio_write(@incoming, @read_buf, count) }
      true
    end

    private def send_pending : Nil
      @write_mutex.synchronize { drain_remaining }
    end

    # Must be called with `@write_mutex` held. Drains all pending bytes from `@outgoing`
    # into `@socket` using `@write_buf` without allocating.
    private def drain_remaining : Nil
      loop do
        written, more = @ssl_mutex.synchronize { drain_chunk_unlocked }
        @socket.write(@write_buf[0, written]) if written > 0
        break unless more
      end
    end

    # Must be called with both `@write_mutex` and `@ssl_mutex` held.
    # Reads up to `@write_buf.size` bytes from `@outgoing` and returns `{bytes_read, more_pending}`.
    private def drain_chunk_unlocked : {Int32, Bool}
      pending = LibCrypto.bio_ctrl_pending(@outgoing).to_i32
      return {0, false} if pending <= 0
      chunk = Math.min(pending, @write_buf.size)
      read = LibCrypto.bio_read(@outgoing, @write_buf, chunk)
      return {0, false} if read <= 0
      {read, pending > read}
    end
  end
end
