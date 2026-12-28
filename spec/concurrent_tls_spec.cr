require "./spec_helper"
require "digest/sha256"

describe ConcurrentTLS::Socket do
  it "completes handshake and verifies DNS and IP hostnames" do
    bundle = TLSTestHelper.generate_cert
    server = TCPServer.new("127.0.0.1", 0)
    port = server.local_address.port
    begin
      handle = ->(sock : TCPSocket) do
        tls = ConcurrentTLS::Socket.server(sock, bundle.server_context)
        begin
          line = tls.gets
          if line
            tls << line.upcase << "\n"
            tls.flush
          end
        ensure
          tls.close
        end
  rescue
    sock.close rescue nil
      end

      spawn do
        while raw = server.accept?
          spawn handle.call(raw)
        end
      end

      # Valid IP hostname
      tls = ConcurrentTLS::Socket.client(TCPSocket.new("127.0.0.1", port), bundle.client_context, "127.0.0.1")
      tls << "hello\n"
      tls.flush
      tls.gets.should eq "HELLO"
      tls.close

      # Valid DNS hostname
      tls2 = ConcurrentTLS::Socket.client(TCPSocket.new("127.0.0.1", port), bundle.client_context, "localhost")
      tls2 << "world\n"
      tls2.flush
      tls2.gets.should eq "WORLD"
      tls2.close

      # Mismatched hostname must fail verification
      expect_raises(ConcurrentTLS::Error) do
        ConcurrentTLS::Socket.client(TCPSocket.new("127.0.0.1", port), bundle.client_context, "wrong.example.com")
      end
    ensure
      server.close
      bundle.cleanup
    end
  end

  it "handles simultaneous full-duplex reads and writes across concurrent fibers" do
    bundle = TLSTestHelper.generate_cert
    server = TCPServer.new("127.0.0.1", 0)
    port = server.local_address.port
    count = 2_000
    begin
      server_done = Channel(Exception?).new(1)
      spawn do
        raw = server.accept
        tls = ConcurrentTLS::Socket.server(raw, bundle.server_context)
        begin
          reader_done = Channel(Exception?).new(1)
          # Server reads `count` frames from client while concurrently pushing `count` frames to client.
          spawn do
            begin
              count.times do |i|
                line = tls.gets
                raise "server expected c:#{i}, got #{line.inspect}" unless line == "c:#{i}"
              end
              reader_done.send(nil)
            rescue ex
              reader_done.send(ex)
            end
          end

          count.times do |i|
            tls << "s:#{i}\n"
            tls.flush if (i & 7) == 7
          end
          tls.flush
          server_done.send(reader_done.receive)
        rescue ex
          server_done.send(ex)
        ensure
          tls.close
        end
      end

      client = ConcurrentTLS::Socket.client(TCPSocket.new("127.0.0.1", port), bundle.client_context, "127.0.0.1")
      client_read_done = Channel(Exception?).new(1)
      spawn do
        begin
          count.times do |i|
            line = client.gets
            raise "client expected s:#{i}, got #{line.inspect}" unless line == "s:#{i}"
          end
          client_read_done.send(nil)
        rescue ex
          client_read_done.send(ex)
        end
      end

      count.times do |i|
        client << "c:#{i}\n"
        client.flush if (i & 7) == 7
      end
      client.flush

      client_read_done.receive.try { |ex| raise ex }
      server_done.receive.try { |ex| raise ex }
      client.close
    ensure
      server.close
      bundle.cleanup
    end
  end

  it "transfers multi-chunk (>64 KiB) payloads simultaneously in both directions" do
    bundle = TLSTestHelper.generate_cert
    server = TCPServer.new("127.0.0.1", 0)
    port = server.local_address.port
    payload_a = Random.new(1).random_bytes(512 * 1024)
    payload_b = Random.new(2).random_bytes(512 * 1024)
    digest_a = Digest::SHA256.hexdigest(payload_a)
    digest_b = Digest::SHA256.hexdigest(payload_b)

    begin
      server_hash = Channel(String | Exception).new(1)
      spawn do
        raw = server.accept
        tls = ConcurrentTLS::Socket.server(raw, bundle.server_context)
        begin
          write_done = Channel(Exception?).new(1)
          spawn do
            begin
              tls.write(payload_b)
              tls.flush
              write_done.send(nil)
            rescue ex
              write_done.send(ex)
            end
          end

          buf = Bytes.new(payload_a.size)
          tls.read_fully(buf)
          write_done.receive.try { |ex| raise ex }
          server_hash.send(Digest::SHA256.hexdigest(buf))
        rescue ex
          server_hash.send(ex)
        ensure
          tls.close
        end
      end

      client = ConcurrentTLS::Socket.client(TCPSocket.new("127.0.0.1", port), bundle.client_context, "127.0.0.1")
      client_hash = Channel(String | Exception).new(1)
      spawn do
        begin
          buf = Bytes.new(payload_b.size)
          client.read_fully(buf)
          client_hash.send(Digest::SHA256.hexdigest(buf))
        rescue ex
          client_hash.send(ex)
        end
      end

      client.write(payload_a)
      client.flush

      res_c = client_hash.receive
      raise res_c if res_c.is_a?(Exception)
      res_c.should eq digest_b

      res_s = server_hash.receive
      raise res_s if res_s.is_a?(Exception)
      res_s.should eq digest_a
      client.close
    ensure
      server.close
      bundle.cleanup
    end
  end

  it "closes cleanly without deadlocking a blocked reader fiber" do
    bundle = TLSTestHelper.generate_cert
    server = TCPServer.new("127.0.0.1", 0)
    port = server.local_address.port
    begin
      accepted = Channel(ConcurrentTLS::Socket).new(1)
      spawn do
        raw = server.accept
        accepted.send(ConcurrentTLS::Socket.server(raw, bundle.server_context))
      end

      client = ConcurrentTLS::Socket.client(TCPSocket.new("127.0.0.1", port), bundle.client_context, "127.0.0.1")
      srv_tls = accepted.receive

      reader_exited = Channel(Bool).new(1)
      spawn do
        begin
          buf = Bytes.new(64)
          client.read(buf)
          reader_exited.send(true)
        rescue IO::Error
          reader_exited.send(true)
        end
      end

      sleep 20.milliseconds
      client.close
      select
      when ok = reader_exited.receive
        ok.should be_true
      when timeout(2.seconds)
        fail "Blocked reader fiber did not wake up after close"
      end
      srv_tls.close
    ensure
      server.close
      bundle.cleanup
    end
  end
end
