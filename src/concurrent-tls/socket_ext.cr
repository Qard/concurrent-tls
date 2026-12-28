require "socket"

{% if flag?(:execution_context) %}
  # Opt-in extension for plaintext `::Socket` full-duplex safety under `-Dexecution_context`.
  #
  # A socket belongs to the event loop of the thread that last waited on it. While a fiber
  # waits for input on one thread, Crystal's standard library raises `"Can't transfer fd=..."`
  # if a fiber on another thread waits for write readiness on the same socket (typically when
  # kernel send buffers fill under load). Retrying with short exponential backoff lets both
  # directions proceed cleanly without losing or duplicating bytes.
  class Socket
    private FIRST_RETRY = 50.microseconds
    private LAST_RETRY  = 2.milliseconds

    private def unbuffered_read(slice : Bytes) : Int32
      shared_between_threads(@read_timeout) { @fd_lock.read { system_read(slice) } }
    end

    private def unbuffered_write(slice : Bytes) : Nil
      until slice.empty?
        slice += shared_between_threads(@write_timeout) { @fd_lock.write { system_write(slice) } }
      end
    end

    private def shared_between_threads(timeout : Time::Span?, & : -> Int32) : Int32
      started = nil
      pause = FIRST_RETRY
      loop do
        begin
          return yield
        rescue ex : RuntimeError
          raise ex unless ex.message.try(&.starts_with?("Can't transfer fd="))
        end
        now = Time.instant
        started ||= now
        raise IO::TimeoutError.new if timeout && now - started > timeout
        sleep pause
        pause = Math.min(pause * 2, LAST_RETRY)
      end
    end
  end
{% end %}
