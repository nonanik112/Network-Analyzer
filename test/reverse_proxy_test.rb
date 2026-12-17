# test/reverse_proxy_test.rb
# Ters proxy modülünün çevrimdışı birim ve yerel yaşam döngüsü testleri.
# Dış ağa çıkılmaz; upstream ve proxy yalnızca 127.0.0.1 üzerinde çalışır.
require 'socket'
require 'json'
require 'tmpdir'
require_relative '../lib/network_analyzer/reverse_proxy'
require_relative '../lib/network_analyzer/reverse_proxy_worker'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

RP = NetworkAnalyzer::ReverseProxy
RPW = NetworkAnalyzer::ReverseProxyWorker

ALLOW = ->(_host) { true }
DENY = ->(_host) { false }

def base_cfg(overrides = {})
  {
    'consent' => true, 'authorized' => true,
    'upstream_host' => '127.0.0.1', 'upstream_scheme' => 'http',
    'upstream_port' => 3000, 'listen_port' => 8088, 'engine' => 'builtin'
  }.merge(overrides)
end

def free_port
  s = TCPServer.new('127.0.0.1', 0)
  port = s.addr[1]
  s.close
  port
end

def http_exchange(port, raw_request, read_timeout: 5)
  sock = TCPSocket.new('127.0.0.1', port)
  sock.write(raw_request)
  sock.close_write
  out = +''
  deadline = Time.now + read_timeout
  while Time.now < deadline
    begin
      chunk = sock.readpartial(65_536)
      out << chunk
    rescue EOFError, Errno::ECONNRESET
      break
    rescue IO::WaitReadable
      ready = IO.select([sock], nil, nil, 0.2)
      next unless ready
    end
  end
  out
ensure
  sock.close rescue nil
end

# ── Onay ve kapsam kapıları ──────────────────────────────────────────
r = RP.validate_config(base_cfg('consent' => false), scope_check: ALLOW)
assert('gate_consent_required', r[:ok] == false && r[:status] == 'denied' && r[:reason] == 'consent_required' &&
       r[:simulated] == false, r.inspect)
r = RP.validate_config(base_cfg('authorized' => false), scope_check: ALLOW)
assert('gate_authorized_required', r[:reason] == 'consent_required')
r = RP.validate_config(base_cfg('consent' => 'evet', 'authorized' => 'true'), scope_check: ALLOW)
assert('gate_truthy_strings', r[:ok] == true)
r = RP.validate_config(base_cfg('consent' => 'false', 'authorized' => true), scope_check: ALLOW)
assert('gate_false_string_rejected', r[:reason] == 'consent_required')

r = RP.validate_config(base_cfg, scope_check: DENY)
assert('gate_out_of_scope', r[:ok] == false && r[:status] == 'denied' &&
       r[:reason] == 'target_out_of_scope' && r[:target] == '127.0.0.1', r.inspect)
r = RP.validate_config(base_cfg, scope_check: ->(_h) { raise 'scope engine down' })
assert('gate_scope_fail_closed', r[:ok] == false && r[:reason] == 'target_out_of_scope')

# ── Host / adres doğrulama (SSRF & metadata) ─────────────────────────
assert('host_required', RP.validate_config(base_cfg('upstream_host' => ''), scope_check: ALLOW)[:reason] == 'upstream_host_required')
assert('host_invalid_chars',
       RP.validate_config(base_cfg('upstream_host' => 'bad host'), scope_check: ALLOW)[:reason] == 'invalid_upstream_host')
assert('host_scheme_injection',
       RP.validate_config(base_cfg('upstream_host' => 'http://evil.example'), scope_check: ALLOW)[:reason] == 'invalid_upstream_host')
assert('host_path_injection',
       RP.validate_config(base_cfg('upstream_host' => '127.0.0.1/path'), scope_check: ALLOW)[:reason] == 'invalid_upstream_host')
%w[metadata.google.internal metadata.azure.com instance-data].each do |h|
  r = RP.validate_config(base_cfg('upstream_host' => h), scope_check: ALLOW)
  assert("host_blocked_#{h.tr('.', '_')}", r[:reason] == 'upstream_blocked_metadata', r.inspect)
end
%w[169.254.169.254 169.254.10.20 fd00:ec2::254 100.100.100.200].each do |ip|
  r = RP.validate_config(base_cfg('upstream_host' => ip), scope_check: ALLOW)
  assert("ip_blocked_#{ip.tr(':', '_')}", r[:ok] == false &&
         %w[upstream_blocked_metadata upstream_not_allowed_address].include?(r[:reason]), r.inspect)
end
r = RP.validate_config(base_cfg('upstream_host' => '::ffff:169.254.169.254'), scope_check: ALLOW)
assert('ipv4_mapped_metadata_blocked', r[:ok] == false &&
       %w[upstream_blocked_metadata upstream_not_allowed_address].include?(r[:reason]), r.inspect)
r = RP.validate_config(base_cfg('upstream_host' => '0.0.0.0'), scope_check: ALLOW)
assert('ip_unspecified_blocked', r[:ok] == false && r[:reason] == 'upstream_not_allowed_address', r.inspect)
r = RP.validate_config(base_cfg('upstream_host' => '224.0.0.1'), scope_check: ALLOW)
assert('ip_multicast_blocked', r[:ok] == false && r[:reason] == 'upstream_not_allowed_address', r.inspect)

assert('scheme_invalid', RP.validate_config(base_cfg('upstream_scheme' => 'ftp'), scope_check: ALLOW)[:reason] == 'invalid_upstream_scheme')
assert('upstream_port_invalid', RP.validate_config(base_cfg('upstream_port' => 0), scope_check: ALLOW)[:reason] == 'invalid_upstream_port')
assert('upstream_port_text', RP.validate_config(base_cfg('upstream_port' => 'abc'), scope_check: ALLOW)[:reason] == 'invalid_upstream_port')
assert('listen_port_invalid',
       RP.validate_config(base_cfg('listen_port' => 80), scope_check: ALLOW)[:reason] == 'invalid_listen_port')
assert('listen_port_max',
       RP.validate_config(base_cfg('listen_port' => 70000), scope_check: ALLOW)[:reason] == 'invalid_listen_port')
r = RP.validate_config(base_cfg('upstream_host' => '127.0.0.1', 'upstream_port' => 8088, 'listen_port' => 8088), scope_check: ALLOW)
assert('listen_upstream_conflict', r[:ok] == false && r[:reason] == 'listen_port_conflicts_upstream', r.inspect)

r = RP.validate_config(base_cfg, scope_check: ALLOW)
assert('config_ok_loopback_only',
       r[:ok] == true && r[:status] == 'completed' && r[:simulated] == false &&
       r[:config][:listen_host] == '127.0.0.1' && r[:config][:listen_port] == 8088 &&
       r[:config][:upstream_host] == '127.0.0.1' && r[:config][:upstream_port] == 3000, r.inspect)

# ── Plan üretimi ─────────────────────────────────────────────────────
%w[builtin nginx caddy haproxy socat].each do |engine|
  pl = RP.plan(base_cfg('engine' => engine), scope_check: ALLOW)
  snip = pl[:snippets][engine] || {}
  text = JSON.generate(pl)
  assert("plan_#{engine}",
         pl[:status] == 'completed' && pl[:simulated] == false && pl[:engine] == engine &&
         pl[:listen_host] == '127.0.0.1' && pl[:listen_external] == false &&
         snip[:listen] == '127.0.0.1:8088' && !text.include?('0.0.0.0') &&
         snip.values.any? { |v| v.to_s.include?('127.0.0.1') },
         (snip[:listen] || '').to_s)
end
pl = RP.plan(base_cfg('engine' => 'nginx'), scope_check: ALLOW)
assert('plan_nginx_bind_loopback', pl[:snippets]['nginx'][:config].include?('listen 127.0.0.1:8088;'))
pl = RP.plan(base_cfg('engine' => 'bogus'), scope_check: ALLOW)
assert('plan_unsupported_engine', pl[:status] == 'error' && pl[:reason] == 'unsupported_engine')
pl = RP.plan(base_cfg('consent' => false), scope_check: ALLOW)
assert('plan_requires_consent', pl[:status] == 'denied' && pl[:reason] == 'consent_required')

# ── Araç durumu / politika ───────────────────────────────────────────
ts = RP.tool_status
assert('tool_status_shape',
       ts[:status] == 'ok' && ts[:simulated] == false && ts[:builtin][:available] == true &&
       ts[:builtin][:listen_host] == '127.0.0.1' && ts[:policy][:listen_host] == '127.0.0.1' &&
       ts[:policy][:open_proxy] == false && ts[:policy][:forward_proxy] == false &&
       ts[:policy][:consent_required] == true, ts[:policy].inspect)
assert('tool_status_catalog',
       %w[nginx caddy haproxy mitmproxy socat traefik].all? { |n| ts[:tools][n].is_a?(Hash) && ts[:tools][n].key?(:available) })
assert('tool_status_count_consistent',
       ts[:available_count] == ts[:tools].count { |_k, v| v[:available] })
st = RP.status(nil)
assert('status_not_running', st[:status] == 'ok' && st[:running] == false && st[:runtime].nil? &&
       st[:simulated] == false)
st = RP.status({ pid: 2_000_000_000, listen_port: 8088 })
assert('status_dead_pid_not_running', st[:running] == false && st[:runtime][:alive] == false)

# ── Worker config doğrulama ──────────────────────────────────────────
bad_worker = [
  { 'listen_port' => 80, 'upstream_host' => '127.0.0.1', 'upstream_port' => 3000 },
  { 'listen_port' => 8088, 'upstream_host' => '127.0.0.1', 'upstream_port' => 3000, 'upstream_scheme' => 'ftp' },
  { 'listen_port' => 8088, 'upstream_host' => '127.0.0.1', 'upstream_port' => 0 },
  { 'listen_port' => 8088, 'upstream_host' => 'bad host', 'upstream_port' => 3000 }
]
bad_worker.each_with_index do |cfg, i|
  raised = begin
    RPW.new(cfg)
    false
  rescue ArgumentError
    true
  end
  assert("worker_invalid_config_#{i}", raised)
end

# ── Gerçek yerel yaşam döngüsü: stub upstream + worker ──────────────
upstream_port = free_port
listen_port = free_port
listen_port = free_port while listen_port == upstream_port
upstream_requests = []
up_req_mutex = Mutex.new
upstream_server = TCPServer.new('127.0.0.1', upstream_port)
upstream_running = true
upstream_thread = Thread.new do
  while upstream_running
    sock = begin
      upstream_server.accept
    rescue StandardError
      nil
    end
    break unless sock
    Thread.new(sock) do |s|
      begin
        line = s.gets
        next unless line
        method, target, _ = line.strip.split(' ', 3)
        headers = {}
        while (h = s.gets) && h != "\r\n" && h != "\n"
          k, v = h.split(':', 2)
          headers[k.to_s.strip.downcase] = v.to_s.strip
        end
        len = headers['content-length'].to_i
        body = len > 0 ? s.read(len).to_s : ''
        up_req_mutex.synchronize do
          upstream_requests << { method: method, target: target, headers: headers, body: body }
        end
        payload = "UPSTREAM_OK #{method} #{target}"
        s.write("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Upstream: stub\r\n" \
                "Content-Length: #{payload.bytesize}\r\nConnection: close\r\n\r\n#{payload}")
      rescue StandardError
        nil
      ensure
        s.close rescue nil
      end
    end
  end
end

state = { proxy_runtime: nil }
mutex = Mutex.new
audits = []
audit = proc { |entry| audits << entry }

begin
  # Onaysız başlatma worker başlatmaz
  r = RP.start(base_cfg('consent' => false, 'listen_port' => listen_port),
               state: state, mutex: mutex, scope_check: ALLOW, audit: audit)
  assert('start_consent_denied', r[:status] == 'denied' && r[:reason] == 'consent_required' &&
         state[:proxy_runtime].nil? && audits.empty?)

  r = RP.start(base_cfg('listen_port' => listen_port), state: state, mutex: mutex, scope_check: DENY, audit: audit)
  assert('start_scope_denied', r[:status] == 'denied' && r[:reason] == 'target_out_of_scope' &&
         state[:proxy_runtime].nil?)

  r = RP.start({ 'consent' => true, 'authorized' => true, 'upstream_host' => '169.254.169.254',
                 'upstream_port' => upstream_port, 'listen_port' => listen_port },
               state: state, mutex: mutex, scope_check: ALLOW, audit: audit)
  assert('start_metadata_denied', r[:status] == 'error' && r[:reason] == 'upstream_blocked_metadata' &&
         state[:proxy_runtime].nil?, r.inspect)

  start_cfg = base_cfg('upstream_host' => '127.0.0.1', 'upstream_port' => upstream_port,
                       'listen_port' => listen_port, 'engine' => 'builtin')
  r = RP.start(start_cfg, state: state, mutex: mutex, scope_check: ALLOW, audit: audit)
  assert('start_ok', r[:status] == 'completed' && r[:running] == true &&
         r[:simulated] == false && r[:runtime][:listen_host] == '127.0.0.1' &&
         r[:runtime][:listen_port] == listen_port && r[:runtime][:open_proxy] == false, r.inspect)
  assert('start_runtime_recorded', state[:proxy_runtime].is_a?(Hash) &&
         state[:proxy_runtime][:pid].to_i > 0 && state[:proxy_runtime][:listen_host] == '127.0.0.1')
  assert('start_audit_logged', audits.length == 1 && audits.first[:action] == 'reverse_proxy_start' &&
         audits.first[:result][:pid].to_i > 0, audits.inspect)

  # Aynı anda ikinci başlatma reddedilir
  r2 = RP.start(base_cfg('listen_port' => free_port), state: state, mutex: mutex, scope_check: ALLOW, audit: audit)
  assert('start_already_running', r2[:status] == 'error' && r2[:reason] == 'proxy_already_running', r2.inspect)

  st = RP.status(state[:proxy_runtime])
  assert('status_running', st[:running] == true && st[:runtime][:listen_host] == '127.0.0.1')

  # Geçerli istek upstream'e iletilir
  raw = "GET /hello?x=1 HTTP/1.1\r\nHost: client.local\r\nProxy-Authorization: Basic abc\r\n" \
        "X-Custom: deger\r\nConnection: close\r\n\r\n"
  resp = http_exchange(listen_port, raw)
  line = resp.lines.first.to_s.strip
  body = resp.split("\r\n\r\n", 2)[1].to_s
  assert('proxy_get_forwarded', line.include?('200') && body.include?('UPSTREAM_OK GET /hello?x=1'),
         "#{line} | #{body[0, 80]}")
  assert('proxy_response_header_passthrough', resp.downcase.include?('x-upstream: stub') && resp.downcase.include?('x-content-type-options: nosniff'))
  req = up_req_mutex.synchronize { upstream_requests.last }
  assert('proxy_upstream_host_fixed', req && req[:headers]['host'] == "127.0.0.1:#{upstream_port}",
         req && req[:headers]['host'])
  assert('proxy_upstream_xff_loopback', req && req[:headers]['x-forwarded-for'] == '127.0.0.1')
  assert('proxy_strips_proxy_auth', req && !req[:headers].key?('proxy-authorization'))
  assert('proxy_forwards_custom_header', req && req[:headers]['x-custom'] == 'deger')
  assert('proxy_keeps_original_host_header', req && req[:headers]['x-forwarded-host'] == 'client.local')

  # Origin-form dışı ve yasak metotlar reddedilir
  resp = http_exchange(listen_port, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n")
  assert('proxy_rejects_connect', resp.lines.first.to_s.include?('405'), resp.lines.first.inspect)
  resp = http_exchange(listen_port, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
  assert('proxy_rejects_absolute_form', resp.lines.first.to_s.include?('400'), resp.lines.first.inspect)
  resp = http_exchange(listen_port, "GET //evil.example/ HTTP/1.1\r\nHost: x\r\n\r\n")
  assert('proxy_rejects_double_slash', resp.lines.first.to_s.include?('400'), resp.lines.first.inspect)
  resp = http_exchange(listen_port, "TRACE / HTTP/1.1\r\nHost: x\r\n\r\n")
  assert('proxy_rejects_trace', resp.lines.first.to_s.include?('405'), resp.lines.first.inspect)
  resp = http_exchange(listen_port, "GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n")
  assert('proxy_rejects_transfer_encoding', resp.lines.first.to_s.include?('400'), resp.lines.first.inspect)
  resp = http_exchange(listen_port, "POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 999999999\r\n\r\n")
  assert('proxy_rejects_large_body', resp.lines.first.to_s.include?('413'), resp.lines.first.inspect)
  assert('proxy_rejected_requests_not_forwarded',
         up_req_mutex.synchronize { upstream_requests.length } == 1)

  # Durdurma
  r = RP.stop(state: state, mutex: mutex, audit: audit)
  assert('stop_ok', r[:status] == 'completed' && r[:stopped] == true && state[:proxy_runtime].nil?, r.inspect)
  assert('stop_audit_logged', audits.length == 2 && audits.last[:action] == 'reverse_proxy_stop')
  sleep 0.15
  closed = begin
    TCPSocket.new('127.0.0.1', listen_port).close
    false
  rescue StandardError
    true
  end
  assert('stop_port_closed', closed)
  r = RP.stop(state: state, mutex: mutex, audit: audit)
  assert('stop_not_running', r[:status] == 'ok' && r[:stopped] == false && r[:reason] == 'not_running')
rescue => e
  assert('live_proxy_exception', false, "#{e.class}: #{e.message} #{e.backtrace&.first}")
ensure
  begin
    RP.stop(state: state, mutex: mutex) if state[:proxy_runtime]
  rescue StandardError
    nil
  end
  upstream_running = false
  upstream_server.close rescue nil
  upstream_thread.join(1)
end

puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
