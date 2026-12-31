# encoding: UTF-8
# test/flood_reachability_test.rb
# Flood erişilebilirlik probu birim testleri. Dış ağa çıkılmaz; yalnızca
# 127.0.0.1 üzerinde açılan yerel stub sunucular kullanılır.
require 'socket'
require 'timeout'
require_relative '../lib/network_analyzer/flood_reachability'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

FR = NetworkAnalyzer::FloodReachability

def closed_port
  server = TCPServer.new('127.0.0.1', 0)
  port = server.addr[1]
  server.close
  port
end

class StubHttpServer
  attr_reader :port

  def initialize(status: 200, body: 'OK', hang: false)
    @status = status
    @body = body
    @hang = hang
    @requests = []
    @mutex = Mutex.new
    @server = TCPServer.new('127.0.0.1', 0)
    @port = @server.addr[1]
    @running = true
    @thread = Thread.new do
      while @running
        begin
          client = @server.accept
        rescue IOError, Errno::EBADF, Errno::EINVAL
          break
        end
        Thread.new(client) do |c|
          begin
            line = c.gets
            while (h = c.gets)
              break if h == "\r\n" || h == "\n"
            end
            @mutex.synchronize { @requests << line.to_s.strip }
            if @hang
              IO.select([c], nil, nil, 1.0)
            else
              resp = "HTTP/1.1 #{@status} OK\r\nContent-Length: #{@body.bytesize}\r\nConnection: close\r\n\r\n#{@body}"
              c.write(resp)
            end
          rescue IOError, Errno::ECONNRESET, Errno::EPIPE, Errno::EBADF, Errno::EINVAL
            nil
          ensure
            c.close rescue nil
          end
        end
      end
    end
  end

  def requests
    @mutex.synchronize { @requests.dup }
  end

  def stop
    @running = false
    @server.close rescue nil
    @thread.join(0.5)
    @thread.kill if @thread.alive?
  end
end

class StubUdpServer
  attr_reader :port, :received

  def initialize(respond: true)
    @socket = UDPSocket.new
    @socket.bind('127.0.0.1', 0)
    @port = @socket.addr[1]
    @respond = respond
    @received = []
    @mutex = Mutex.new
    @running = true
    @thread = Thread.new do
      while @running
        ready = IO.select([@socket], nil, nil, 0.1)
        next unless ready
        begin
          data, addr = @socket.recvfrom_nonblock(2048)
          @mutex.synchronize { @received << data }
          @socket.send('PONG', 0, addr[3], addr[1]) if @respond
        rescue IO::WaitReadable, Errno::ECONNRESET, Errno::EBADF, IOError
          nil
        end
      end
    end
  end

  def received
    @mutex.synchronize { @received.dup }
  end

  def stop
    @running = false
    @thread.join(0.5)
    @thread.kill if @thread.alive?
    @socket.close rescue nil
  end
end

# HTTP: gerçek GET isteği aynı porttan yanıt alıyor mu?
http = StubHttpServer.new
begin
  r = FR.probe(target: '127.0.0.1', type: 'http', port: http.port,
               remote_ip: '127.0.0.1', connect_timeout: 0.5, read_timeout: 0.5,
               icmp_probe: -> { raise 'HTTP probu ICMP kullanmamali' })
  assert('http_reachable_true',
         r[:reachable] == true && r[:state] == 'http_response_received',
         r.inspect)
  assert('http_uses_actual_protocol_and_port',
         r[:method] == 'http_get' && r[:protocol] == 'tcp' && r[:port] == http.port,
         r.slice(:method, :protocol, :port).inspect)
  assert('http_probe_sends_get',
         http.requests.any? { |line| line.start_with?('GET / HTTP/1.0') },
         http.requests.inspect)
  assert('http_probe_reports_timeouts',
         r[:connect_timeout_s] == 0.5 && r[:read_timeout_s] == 0.5 && r[:latency_ms].is_a?(Numeric),
         r.slice(:connect_timeout_s, :read_timeout_s, :latency_ms).inspect)
ensure
  http.stop
end

# HTTP yanıtı olmayan (bağlantıyı kabul edip susan) uç: sınırlı sürede false.
hang = StubHttpServer.new(hang: true)
begin
  t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  r = FR.probe(target: '127.0.0.1', type: 'http', port: hang.port,
               remote_ip: '127.0.0.1', connect_timeout: 0.3, read_timeout: 0.2)
  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
  assert('hanging_http_unreachable',
         r[:reachable] == false && r[:state] == 'http_no_response',
         r.inspect)
  assert('hanging_http_bounded', elapsed < 1.0, "elapsed=#{elapsed.round(3)}")
ensure
  hang.stop
end

# İptal sinyali probu kısa aralıkla keser; asılı okumada uzun timeout beklenmez.
hang_cancel = StubHttpServer.new(hang: true)
begin
  t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  cancel_proc = -> { (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) > 0.08 }
  r = FR.probe(target: '127.0.0.1', type: 'http', port: hang_cancel.port,
               remote_ip: '127.0.0.1', connect_timeout: 0.3, read_timeout: 1.0,
               cancelled: cancel_proc)
  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
  assert('http_probe_cancellable',
         r[:cancelled] == true && r[:state] == 'cancelled' && elapsed < 0.5,
         "elapsed=#{elapsed.round(3)} #{r.inspect}")
ensure
  hang_cancel.stop
end

# UDP yanıtı beklenirken iptal: timeout dolmadan cancelled döner.
udp_cancel = StubUdpServer.new(respond: false)
begin
  t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  cancel_proc = -> { (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) > 0.08 }
  r = FR.probe(target: '127.0.0.1', type: 'udp', port: udp_cancel.port,
               remote_ip: '127.0.0.1', connect_timeout: 0.3, read_timeout: 1.0,
               cancelled: cancel_proc)
  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
  assert('udp_probe_cancellable',
         r[:cancelled] == true && r[:state] == 'cancelled' && elapsed < 0.5,
         "elapsed=#{elapsed.round(3)} #{r.inspect}")
ensure
  udp_cancel.stop
end

# TCP SYN testi: aynı portta TCP connect başarılı.
tcp = TCPServer.new('127.0.0.1', 0)
tcp_port = tcp.addr[1]
begin
  r = FR.probe(target: 'localhost', type: 'tcp_syn', port: tcp_port,
               remote_ip: '127.0.0.1', connect_timeout: 0.5)
  assert('tcp_connect_reachable',
         r[:reachable] == true && r[:state] == 'tcp_connected' &&
         r[:method] == 'tcp_connect' && r[:protocol] == 'tcp' && r[:port] == tcp_port,
         r.inspect)
ensure
  tcp.close rescue nil
end

# Kapalı port: false ve bağlantı reddi durumu.
dead_port = closed_port
r = FR.probe(target: '127.0.0.1', type: 'http', port: dead_port,
             remote_ip: '127.0.0.1', connect_timeout: 0.3, read_timeout: 0.3)
assert('closed_port_unreachable',
       r[:reachable] == false &&
       %w[tcp_connection_refused connect_timeout host_unreachable http_probe_error timeout].include?(r[:state]),
       r.inspect)

# UDP yanıt veren stub: gerçek UDP paketi gidip yanıt alınıyor.
udp = StubUdpServer.new(respond: true)
begin
  r = FR.probe(target: '127.0.0.1', type: 'udp', port: udp.port,
               remote_ip: '127.0.0.1', connect_timeout: 0.3, read_timeout: 0.5)
  assert('udp_response_reachable',
         r[:reachable] == true && r[:state] == 'udp_response_received' &&
         r[:method] == 'udp_send' && r[:protocol] == 'udp',
         r.inspect)
ensure
  udp.stop
end

# UDP yanıt vermeyen stub: el sıkışma olmadığından erişilebilirlik bilinmiyor (nil).
udp_silent = StubUdpServer.new(respond: false)
begin
  r = FR.probe(target: '127.0.0.1', type: 'udp', port: udp_silent.port,
               remote_ip: '127.0.0.1', connect_timeout: 0.3, read_timeout: 0.2)
  assert('udp_no_response_unknown',
         r[:reachable].nil? && r[:state] == 'udp_no_response',
         r.inspect)
ensure
  udp_silent.stop
end

# DNS Flood probu gerçek DNS sorgusu gönderir.
dns_udp = StubUdpServer.new(respond: true)
begin
  r = FR.probe(target: '127.0.0.1', type: 'dns_flood', port: dns_udp.port,
               remote_ip: '127.0.0.1', dns_domain: 'example.com',
               connect_timeout: 0.3, read_timeout: 0.5)
  assert('dns_probe_reachable',
         r[:reachable] == true && r[:method] == 'dns_query' && r[:protocol] == 'udp',
         r.inspect)
  assert('dns_probe_sent_dns_query',
         dns_udp.received.any? { |d| d.bytesize > 12 && d.bytes.include?(0) },
         dns_udp.received.map { |d| d.bytesize }.inspect)
ensure
  dns_udp.stop
end

# ICMP tipi yalnızca ICMP probunu kullanır (test_icmp_probe ile yönlendirilir).
r = FR.probe(target: '127.0.0.1', type: 'icmp', port: 0, remote_ip: '127.0.0.1',
             icmp_probe: -> { { reachable: false, latency_ms: nil, loss_pct: 100.0 } })
assert('icmp_uses_icmp_probe',
       r[:reachable] == false && r[:method] == 'icmp_echo' &&
       r[:protocol] == 'icmp' && r[:loss_pct] == 100.0,
       r.inspect)

# Bilinmeyen flood tipi: erişilebilirlik bilinmiyor (fail-closed iddia yok).
r = FR.probe(target: '127.0.0.1', type: 'bilinmeyen', port: 80, remote_ip: '127.0.0.1')
assert('unsupported_type_unknown',
       r[:reachable].nil? && r[:state] == 'unsupported_flood_type',
       r.inspect)

puts $fails.zero? ? "\nTüm flood erişilebilirlik testleri geçti." : "\nBaşarısız: #{$fails}"
exit($fails.zero? ? 0 : 1)
