# encoding: UTF-8
# lib/network_analyzer/flood_reachability.rb
# Flood testi oncesi/sonrasi erisilebilirlik probu.
#
# Onemli: HTTP ve TCP flood testlerinde ICMP ping kullanilmaz; hedefin
# gercek test portuna/protokolune gidilir. Boylece ICMP'yi engelleyen ama
# TCP/HTTP portu acik olan hedefler yanlislikla "erisilemez" gorunmez.
require 'socket'
require 'timeout'
require 'resolv'
require 'securerandom'

module NetworkAnalyzer
  module FloodReachability
    CONNECT_TIMEOUT_SEC = 1.0
    READ_TIMEOUT_SEC = 1.0
    MAX_HTTP_RESPONSE_BYTES = 512
    HTTP_PATH = '/'

    class << self
      def probe(target:, type:, port:, remote_ip: nil, dns_domain: nil,
                connect_timeout: CONNECT_TIMEOUT_SEC, read_timeout: READ_TIMEOUT_SEC,
                icmp_probe: nil, cancelled: nil)
        flood_type = type.to_s
        target_str = target.to_s.strip
        port_num = port.to_i
        cancel_proc = cancelled.respond_to?(:call) ? cancelled : nil
        method_name, protocol, connect_t, read_t = flood_meta(flood_type, connect_timeout, read_timeout)
        base = {
          method: method_name,
          protocol: protocol,
          port: protocol == 'icmp' ? nil : port_num,
          connect_timeout_s: connect_t,
          read_timeout_s: read_t
        }
        return cancelled_result(base) if cancel_requested?(cancel_proc)

        case flood_type
        when 'http'
          ip = probe_ip(remote_ip, target_str, connect_t)
          return base.merge(reachable: false, state: 'dns_resolution_failed',
                            detail: 'Hedef cozumlenemedi', latency_ms: nil, loss_pct: nil) unless ip
          probe_http(target_str, ip, port_num, connect_t, read_t, base, cancel_proc)
        when 'tcp_syn'
          ip = probe_ip(remote_ip, target_str, connect_t)
          return base.merge(reachable: false, state: 'dns_resolution_failed',
                            detail: 'Hedef cozumlenemedi', latency_ms: nil, loss_pct: nil) unless ip
          probe_tcp(ip, port_num, connect_t, base, cancel_proc)
        when 'udp', 'dns_flood'
          ip = probe_ip(remote_ip, target_str, connect_t)
          return base.merge(reachable: false, state: 'dns_resolution_failed',
                            detail: 'Hedef cozumlenemedi', latency_ms: nil, loss_pct: nil) unless ip
          probe_udp(ip, port_num, read_t, flood_type, dns_domain, base, cancel_proc)
        when 'icmp', 'ping_flood'
          probe_icmp(icmp_probe, base, cancel_proc)
        else
          base.merge(reachable: nil, state: 'unsupported_flood_type',
                     detail: "Desteklenmeyen flood tipi: #{flood_type}",
                     latency_ms: nil, loss_pct: nil)
        end
      rescue => e
        (defined?(base) && base ? base : {}).merge(
          reachable: false, state: 'probe_error', detail: safe_error(e),
          latency_ms: nil, loss_pct: nil
        )
      end

      private

      def flood_meta(type, connect_timeout, read_timeout)
        case type
        when 'http'
          ['http_get', 'tcp', connect_timeout.to_f, read_timeout.to_f]
        when 'tcp_syn'
          ['tcp_connect', 'tcp', connect_timeout.to_f, connect_timeout.to_f]
        when 'udp'
          ['udp_send', 'udp', connect_timeout.to_f, read_timeout.to_f]
        when 'dns_flood'
          ['dns_query', 'udp', connect_timeout.to_f, read_timeout.to_f]
        when 'icmp', 'ping_flood'
          ['icmp_echo', 'icmp', connect_timeout.to_f, connect_timeout.to_f]
        else
          ['none', nil, connect_timeout.to_f, read_timeout.to_f]
        end
      end

      def probe_ip(remote_ip, target, timeout)
        candidate = remote_ip.to_s.strip
        return candidate if candidate.match?(/\A\d{1,3}(?:\.\d{1,3}){3}\z/) || candidate.include?(':')
        resolved = Timeout.timeout(timeout) { Resolv.getaddress(target) }
        resolved.to_s
      rescue
        nil
      end

      def probe_http(target, ip, port, connect_timeout, read_timeout, base, cancel_proc = nil)
        started = monotonic
        sock = nil
        begin
          return cancelled_result(base) if cancel_requested?(cancel_proc)
          sock = Socket.tcp(ip, port, connect_timeout: connect_timeout)
          return cancelled_result(base) if cancel_requested?(cancel_proc)
          request = "GET #{HTTP_PATH} HTTP/1.0\r\nHost: #{target}\r\nConnection: close\r\n\r\n"
          sock.write(request)
          wait_state = wait_readable(sock, read_timeout, cancel_proc)
          return cancelled_result(base) if wait_state == :cancelled
          response = ''.b
          if wait_state == :ready
            begin
              response = sock.read_nonblock(MAX_HTTP_RESPONSE_BYTES).to_s.b
            rescue EOFError, IO::WaitReadable, Errno::ECONNRESET
              response = ''.b
            end
          end
          latency = elapsed_ms(started)
          if response.empty?
            base.merge(
              reachable: false, state: 'http_no_response',
              detail: "TCP baglantisi kuruldu fakat #{read_timeout}s icinde HTTP yaniti gelmedi",
              latency_ms: latency, loss_pct: nil
            )
          else
            base.merge(
              reachable: true, state: 'http_response_received',
              detail: "HTTP yaniti alindi (#{response.bytesize} bayt)",
              latency_ms: latency, loss_pct: nil
            )
          end
        rescue => e
          base.merge(
            reachable: false, state: failure_state(e, 'http'),
            detail: safe_error(e), latency_ms: elapsed_ms(started), loss_pct: nil
          )
        ensure
          sock.close rescue nil
        end
      end

      def probe_tcp(ip, port, connect_timeout, base, cancel_proc = nil)
        started = monotonic
        sock = nil
        begin
          return cancelled_result(base) if cancel_requested?(cancel_proc)
          sock = Socket.tcp(ip, port, connect_timeout: connect_timeout)
          return cancelled_result(base) if cancel_requested?(cancel_proc)
          base.merge(
            reachable: true, state: 'tcp_connected',
            detail: "TCP baglantisi #{connect_timeout}s timeout icinde kuruldu",
            latency_ms: elapsed_ms(started), loss_pct: nil
          )
        rescue => e
          base.merge(
            reachable: false, state: failure_state(e, 'tcp'),
            detail: safe_error(e), latency_ms: elapsed_ms(started), loss_pct: nil
          )
        ensure
          sock.close rescue nil
        end
      end

      def probe_udp(ip, port, read_timeout, flood_type, dns_domain, base, cancel_proc = nil)
        started = monotonic
        sock = nil
        begin
          return cancelled_result(base) if cancel_requested?(cancel_proc)
          family = ip.include?(':') ? Socket::AF_INET6 : Socket::AF_INET
          sock = UDPSocket.new(family)
          sock.connect(ip, port)
          return cancelled_result(base) if cancel_requested?(cancel_proc)
          payload = flood_type == 'dns_flood' ? dns_query_payload(dns_domain) : "\x00".b
          sock.send(payload, 0)
          wait_state = wait_readable(sock, read_timeout, cancel_proc)
          return cancelled_result(base) if wait_state == :cancelled
          latency = elapsed_ms(started)
          unless wait_state == :ready
            return base.merge(
              reachable: nil, state: 'udp_no_response',
              detail: "UDP cevabi #{read_timeout}s icinde gelmedi; UDP el sikismasi olmadigi icin erisilebilirlik dogrulanamadi",
              latency_ms: nil, loss_pct: nil
            )
          end
          data = begin
            sock.recv_nonblock(512)
          rescue EOFError, IO::WaitReadable
            ''.b
          end
          if data.to_s.empty?
            base.merge(
              reachable: nil, state: 'udp_empty_response',
              detail: 'Bos UDP verisi alindi', latency_ms: latency, loss_pct: nil
            )
          else
            base.merge(
              reachable: true, state: 'udp_response_received',
              detail: "UDP yaniti alindi (#{data.bytesize} bayt)",
              latency_ms: latency, loss_pct: nil
            )
          end
        rescue => e
          state = case e
                  when Errno::ECONNREFUSED then 'udp_connection_refused'
                  when Errno::ECONNRESET then 'udp_connection_reset'
                  else failure_state(e, 'udp')
                  end
          base.merge(
            reachable: false, state: state, detail: safe_error(e),
            latency_ms: elapsed_ms(started), loss_pct: nil
          )
        ensure
          sock.close rescue nil
        end
      end

      def probe_icmp(icmp_probe, base, cancel_proc = nil)
        unless icmp_probe.respond_to?(:call)
          return base.merge(
            reachable: nil, state: 'icmp_probe_unavailable',
            detail: 'ICMP probu saglanmadi', latency_ms: nil, loss_pct: nil
          )
        end
        return cancelled_result(base) if cancel_requested?(cancel_proc)
        raw = icmp_probe.call || {}
        return cancelled_result(base) if raw[:cancelled] || cancel_requested?(cancel_proc)
        reachable = raw[:reachable] == true
        base.merge(
          reachable: reachable,
          state: reachable ? 'icmp_echo_reply' : 'icmp_no_reply',
          detail: reachable ? 'ICMP echo yaniti alindi' : 'ICMP echo yaniti alinamadi',
          latency_ms: raw[:latency_ms], loss_pct: raw[:loss_pct]
        )
      rescue => e
        base.merge(
          reachable: false, state: 'icmp_probe_error', detail: safe_error(e),
          latency_ms: nil, loss_pct: nil
        )
      end

      def cancel_requested?(cancel_proc)
        !!(cancel_proc && cancel_proc.call)
      rescue
        false
      end

      def cancelled_result(base)
        base.merge(
          reachable: nil, state: 'cancelled',
          detail: 'Prob acil durdurma ile iptal edildi',
          latency_ms: nil, loss_pct: nil, cancelled: true
        )
      end

      # Kisa araliklarla iptal sinyali kontrol eden okunabilirlik beklemesi.
      def wait_readable(io, timeout, cancel_proc = nil)
        deadline = monotonic + timeout.to_f
        loop do
          return :cancelled if cancel_requested?(cancel_proc)
          remaining = deadline - monotonic
          return :timeout if remaining <= 0
          ready = IO.select([io], nil, nil, [remaining, 0.05].min)
          return :ready if ready && !ready[0].empty?
        end
      end

      def dns_query_payload(domain)
        clean = domain.to_s.strip.downcase.sub(/\.\z/, '')
        labels = clean.split('.').reject(&:empty?)
        return "\x00".b if labels.empty?
        labels = [SecureRandom.hex(4)] + labels
        return "\x00".b unless labels.all? { |l| l.bytesize.between?(1, 63) }
        qname = labels.map { |label| [label.bytesize].pack('C') + label }.join + "\x00"
        [SecureRandom.random_number(65_536), 0x0100, 1, 0, 0, 0].pack('n6') + qname + [1, 1].pack('n2')
      rescue
        "\x00".b
      end

      def failure_state(error, kind)
        case error
        when Errno::ECONNREFUSED
          kind == 'udp' ? 'udp_connection_refused' : 'tcp_connection_refused'
        when Errno::ETIMEDOUT
          'connect_timeout'
        when Errno::EHOSTUNREACH, Errno::ENETUNREACH
          'host_unreachable'
        else
          if (defined?(IO::TimeoutError) && error.is_a?(IO::TimeoutError)) ||
             error.class.name.to_s.include?('Timeout')
            'timeout'
          else
            "#{kind}_probe_error"
          end
        end
      end

      def safe_error(error)
        raw = error.message.to_s.dup
        text = begin
          if raw.encoding == Encoding::UTF_8 && raw.valid_encoding?
            raw
          else
            raw.encode(Encoding::UTF_8)
          end
        rescue
          raw.dup.force_encoding(Encoding::BINARY).encode(
            Encoding::UTF_8, invalid: :replace, undef: :replace, replace: '?'
          )
        end
        "#{error.class.name}: #{text}".gsub(/[\x00-\x08\x0B\x0C\x0E-\x1F]/, ' ')[0, 160]
      rescue
        error.class.name.to_s
      end

      def monotonic
        Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end

      def elapsed_ms(started)
        ((monotonic - started) * 1000.0).round(2)
      end
    end
  end
end
