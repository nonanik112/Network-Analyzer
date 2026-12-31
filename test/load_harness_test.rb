# encoding: UTF-8
# test/load_harness_test.rb
# Kontrollü yük testi (ramp) motoru birim testleri.
# Dış ağa çıkılmaz; HTTP ve metrik uçları yalnızca 127.0.0.1 üzerinde
# test içinde açılan stub sunuculardır. Amaç: allowlist/sert sınır/WAF/
# acil durdurma/gerçek metrik davranışını doğrulamak.
require 'json'
require 'socket'
require 'tmpdir'
require 'timeout'
require_relative '../lib/network_analyzer/load_harness'
require_relative '../lib/network_analyzer/evidence_store'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

LH = NetworkAnalyzer::LoadHarness
LH.reset!

ALLOW = ->(_host, action) { action == 'loadtest' }
DENY = ->(_host, _action) { false }
BOOM = ->(_host, _action) { raise 'scope engine down' }

# Basit, çok bağlantılı yerel HTTP stub sunucusu (yalnızca 127.0.0.1).
class StubHttpServer
  attr_reader :port, :requests

  def initialize(&handler)
    @server = TCPServer.new('127.0.0.1', 0)
    @port = @server.addr[1]
    @handler = handler
    @requests = []
    @mutex = Mutex.new
    @running = true
    @threads = []
    @accept = Thread.new do
      while @running
        begin
          sock = @server.accept
        rescue IOError, Errno::EBADF
          break
        end
        @threads << Thread.new(sock) do |s|
          begin
            while @running
              line = s.gets
              break unless line
              path = line.split(' ')[1].to_s
              while (h = s.gets)
                break if h == "\r\n" || h == "\n"
              end
              @mutex.synchronize { @requests << path }
              status, headers, body = @handler.call(path)
              body = body.to_s
              reason = { 200 => 'OK', 403 => 'Forbidden', 429 => 'Too Many Requests',
                         503 => 'Service Unavailable' }[status] || 'OK'
              resp = +"HTTP/1.1 #{status} #{reason}\r\n"
              (headers || {}).each { |k, v| resp << "#{k}: #{v}\r\n" }
              resp << "Content-Length: #{body.bytesize}\r\n"
              resp << "Connection: keep-alive\r\n\r\n"
              resp << body
              s.write(resp)
              s.flush
            end
          rescue IOError, Errno::ECONNRESET, Errno::EPIPE, Errno::EBADF
            nil
          ensure
            s.close rescue nil
          end
        end
      end
    end
  end

  def stop
    @running = false
    @server.close rescue nil
    @accept.join(0.5) rescue nil
    @threads.each { |t| t.join(0.2) }
    @threads.each { |t| t.kill if t.alive? }
  end
end

def allow_for(max_rps: 100, max_concurrency: 5, max_stages: 3, max_stage_duration_sec: 3,
              max_total_duration_sec: 10, hosts: ['127.0.0.1'])
  {
    loaded: true,
    allowed_hosts: hosts,
    max_concurrency: max_concurrency,
    max_rps: max_rps,
    max_stages: max_stages,
    max_stage_duration_sec: max_stage_duration_sec,
    max_total_duration_sec: max_total_duration_sec
  }
end

def preflight_for(port, stages: [1], duration: 1, allow: nil, scope: ALLOW, audit: nil)
  LH.preflight(
    url: "http://127.0.0.1:#{port}/", stages: stages, stage_duration_sec: duration,
    consent: true, authorized: true, scope_check: scope, audit: audit,
    allowlist: allow || allow_for(max_stage_duration_sec: 2, max_total_duration_sec: 4)
  )
end

# -- Durum / caps / allowlist -------------------------------------------------
st = LH.status
assert('status_ok', st[:available] == true && st[:allowlist_loaded] == true &&
       st[:allowed_hosts].include?('127.0.0.1') && st[:requires_consent] == true &&
       st[:requires_authorized] == true && st[:requires_scope] == true &&
       st[:simulated] == false && st[:caps][:max_concurrency] == LH::MAX_CONCURRENCY &&
       st[:caps][:max_rps] == LH::MAX_RPS && st[:caps][:max_total_duration_sec] == LH::MAX_TOTAL_DURATION_SEC,
       st.slice(:available, :allowed_hosts).inspect)
assert('status_safety_ddos_degil', st[:safety_note].include?('DDoS değildir') &&
       st[:safety_note].include?('sert sınır'))
assert('status_defaults', st[:default_stages] == [10, 25, 50] && st[:default_stage_duration_sec] == 10)

Dir.mktmpdir('load-allow') do |dir|
  missing = LH.load_allowlist(path: File.join(dir, 'yok.json'))
  assert('allowlist_missing_fail_closed', missing[:loaded] == false && missing[:reason] == 'allowlist_file_missing')

  bad = File.join(dir, 'bad.json')
  File.write(bad, '{not-json')
  assert('allowlist_invalid_json', LH.load_allowlist(path: bad)[:reason].to_s.start_with?('invalid_json'))

  empty = File.join(dir, 'empty.json')
  File.write(empty, JSON.generate('allowed_hosts' => []))
  assert('allowlist_no_hosts', LH.load_allowlist(path: empty)[:reason] == 'no_allowed_hosts')

  huge = File.join(dir, 'huge.json')
  File.write(huge, JSON.generate(
    'allowed_hosts' => ['127.0.0.1'], 'max_concurrency' => 999_999, 'max_rps' => 999_999,
    'max_stages' => 99, 'max_stage_duration_sec' => 99_999, 'max_total_duration_sec' => 99_999
  ))
  loaded = LH.load_allowlist(path: huge)
  assert('allowlist_hard_caps_clamped',
         loaded[:loaded] == true && loaded[:max_concurrency] == LH::MAX_CONCURRENCY &&
         loaded[:max_rps] == LH::MAX_RPS && loaded[:max_stages] == LH::MAX_STAGES &&
         loaded[:max_stage_duration_sec] == LH::MAX_STAGE_DURATION_SEC &&
         loaded[:max_total_duration_sec] == LH::MAX_TOTAL_DURATION_SEC, loaded.inspect)
end

metrics_missing = LH.load_metrics_allowlist(path: File.expand_path('../config/yok_metrics.json', __dir__))
assert('metrics_allowlist_missing', metrics_missing[:loaded] == false &&
       metrics_missing[:reason] == 'metrics_allowlist_missing')
assert('metrics_allowlist_default', LH.load_metrics_allowlist[:loaded] == true)

# -- Engelli hedefler (fail-closed) ------------------------------------------
blocked = [
  '', 'metadata.google.internal', 'metadata.azure.internal', 'metadata',
  '169.254.169.254', '169.254.10.20', '::ffff:169.254.169.254', '::ffff:127.0.0.1',
  'fe80::1', '0.0.0.0', '224.0.0.1', '255.255.255.255'
]
blocked.each do |host|
  assert("blocked_host_#{host.to_s.gsub(/[^a-zA-Z0-9]/, '_')}", LH.blocked_host?(host) == true, host)
end
assert('allowed_host_not_blocked', LH.blocked_host?('127.0.0.1') == false &&
       LH.blocked_host?('localhost') == false)

# -- Preflight kapıları -------------------------------------------------------
audit = []
cb = ->(payload) { audit << payload }
url_ok = 'http://127.0.0.1:4599/'
allow_ok = allow_for

r = LH.preflight(url: url_ok, stages: [1], stage_duration_sec: 1, consent: false, authorized: true,
                 scope_check: ALLOW, audit: cb, allowlist: allow_ok)
assert('gate_consent_required', r[:status] == 'denied' && r[:reason] == 'consent_required' &&
       r[:simulated] == false && audit.last[:action] == 'load_harness' &&
       audit.last[:result][:status] == 'denied', r.inspect)

r = LH.preflight(url: url_ok, stages: [1], stage_duration_sec: 1, consent: true, authorized: false,
                 scope_check: ALLOW, audit: cb, allowlist: allow_ok)
assert('gate_authorized_required', r[:status] == 'denied' && r[:reason] == 'consent_required')

r = LH.preflight(url: url_ok, stages: [1], stage_duration_sec: 1, consent: 'false', authorized: true,
                 scope_check: ALLOW, audit: cb, allowlist: allow_ok)
assert('gate_false_string_rejected', r[:status] == 'denied' && r[:reason] == 'consent_required')

r = LH.preflight(url: url_ok, stages: [1], stage_duration_sec: 1, consent: true, authorized: true,
                 scope_check: ALLOW, audit: cb, allowlist: { loaded: false, reason: 'x' })
assert('gate_allowlist_unavailable', r[:status] == 'denied' && r[:reason] == 'allowlist_unavailable')

r = LH.preflight(url: url_ok, stages: [1], stage_duration_sec: 1, consent: true, authorized: true,
                 scope_check: ALLOW, audit: cb, allowlist: { loaded: true, allowed_hosts: ['127.0.0.1'] })
assert('gate_invalid_allowlist', r[:status] == 'denied' && r[:reason] == 'invalid_allowlist')

r = LH.preflight(url: '', consent: true, authorized: true, scope_check: ALLOW, allowlist: allow_ok)
assert('gate_empty_url', r[:status] == 'denied' && r[:reason] == 'invalid_target_url')
r = LH.preflight(url: 'ftp://127.0.0.1/', consent: true, authorized: true, scope_check: ALLOW, allowlist: allow_ok)
assert('gate_invalid_scheme', r[:reason] == 'invalid_scheme')
r = LH.preflight(url: 'http://user:pass@127.0.0.1/', consent: true, authorized: true, scope_check: ALLOW,
                 allowlist: allow_ok)
assert('gate_credentials_in_url', r[:reason] == 'credentials_in_url_not_allowed')
r = LH.preflight(url: 'http://10.0.0.1/', consent: true, authorized: true, scope_check: ALLOW,
                 allowlist: allow_ok)
assert('gate_not_allowlisted', r[:status] == 'denied' && r[:reason] == 'target_not_allowlisted', r.inspect)

r = LH.preflight(url: 'http://169.254.169.254/latest/meta-data/', consent: true, authorized: true,
                 scope_check: ALLOW, allowlist: allow_for(hosts: ['169.254.169.254']))
assert('gate_metadata_blocked_even_if_allowlisted', r[:status] == 'denied' && r[:reason] == 'target_blocked')
r = LH.preflight(url: 'http://metadata.google.internal/', consent: true, authorized: true,
                 scope_check: ALLOW, allowlist: allow_for(hosts: ['metadata.google.internal']))
assert('gate_metadata_host_blocked', r[:status] == 'denied' && r[:reason] == 'target_blocked')
r = LH.preflight(url: 'http://[::ffff:127.0.0.1]/', consent: true, authorized: true,
                 scope_check: ALLOW, allowlist: allow_for(hosts: ['::ffff:127.0.0.1']))
assert('gate_ipv4_mapped_blocked', r[:status] == 'denied' && r[:reason] == 'target_blocked')

r = LH.preflight(url: url_ok, consent: true, authorized: true, scope_check: nil, allowlist: allow_ok)
assert('gate_scope_check_unavailable', r[:status] == 'denied' && r[:reason] == 'scope_check_unavailable')
r = LH.preflight(url: url_ok, consent: true, authorized: true, scope_check: DENY, allowlist: allow_ok)
assert('gate_out_of_scope', r[:status] == 'denied' && r[:reason] == 'target_out_of_scope' &&
       r[:target] == '127.0.0.1')
r = LH.preflight(url: url_ok, consent: true, authorized: true, scope_check: BOOM, allowlist: allow_ok)
assert('gate_scope_fail_closed', r[:status] == 'denied' && r[:reason] == 'target_out_of_scope')
assert('gate_audit_recorded', audit.any? { |a| a[:action] == 'load_harness' && a[:result][:status] == 'denied' })
assert('denied_preflights_not_ok', audit.none? { |a| a[:result][:status] == 'ok' })

# -- Aşama normalizasyonu / sert sınırlar -------------------------------------
r = LH.preflight(url: url_ok, stages: '100,1000,5000', stage_duration_sec: 30,
                 consent: true, authorized: true, scope_check: ALLOW,
                 allowlist: allow_for(max_concurrency: 50, max_rps: 100, max_stages: 3,
                                      max_stage_duration_sec: 15, max_total_duration_sec: 45))
assert('preflight_ok_and_clamped',
       r[:status] == 'ok' && r[:target] == '127.0.0.1' && r[:host] == '127.0.0.1' &&
       r[:stages].length == 3 && r[:stages].all? { |s| s[:concurrency] == 50 && s[:duration_sec] == 15 } &&
       r[:warnings].any? { |w| w.include?('Eşzamanlılık') } &&
       r[:warnings].any? { |w| w.include?('süresi') } && r[:simulated] == false &&
       r[:source] == 'controlled_load_harness', r.slice(:stages, :warnings).inspect)

r = LH.preflight(url: url_ok, stages: [10, 20, 30], stage_duration_sec: [4, 4, 4],
                 consent: true, authorized: true, scope_check: ALLOW,
                 allowlist: allow_for(max_concurrency: 5, max_stages: 2,
                                      max_stage_duration_sec: 3, max_total_duration_sec: 5))
assert('preflight_stage_and_total_caps',
       r[:status] == 'ok' && r[:stages] == [
         { concurrency: 5, duration_sec: 3 },
         { concurrency: 5, duration_sec: 2 }
       ] && r[:warnings].any? { |w| w.include?('Toplam süre') }, r[:stages].inspect)

r = LH.preflight(url: url_ok, stages: nil, stage_duration_sec: 0, consent: true, authorized: true,
                 scope_check: ALLOW,
                 allowlist: allow_for(max_concurrency: 100, max_rps: 100, max_stages: 5,
                                      max_stage_duration_sec: 15, max_total_duration_sec: 45))
assert('preflight_defaults', r[:status] == 'ok' && r[:stages].map { |s| s[:concurrency] } == [10, 25, 50] &&
       r[:stages].all? { |s| s[:duration_sec] == 10 }, r[:stages].inspect)

# -- WAF / CAPTCHA / challenge tespiti (gerçek yanıt gövdesi) ----------------
runner_tmp = LH.build_runner(preflight: preflight_for(4599))
det = runner_tmp.send(:detect_protection, '<html>Attention Required! | Cloudflare</html>', {}, 403)
assert('detect_waf_cloudflare', det[:waf] == true && det[:challenge] == false &&
       det[:markers].any? { |m| m.start_with?('waf:') }, det.inspect)
det = runner_tmp.send(:detect_protection, '<html>Verify you are human - reCAPTCHA</html>', {}, 200)
assert('detect_captcha_challenge', det[:waf] == false && det[:challenge] == true &&
       det[:markers].any? { |m| m.start_with?('challenge:') }, det.inspect)
det = runner_tmp.send(:detect_protection, 'Too many requests', {}, 429)
assert('detect_429_rate_limit', det[:waf] == true &&
       det[:markers].include?('status:429_rate_limit'), det.inspect)
det = runner_tmp.send(:detect_protection, 'normal sayfa', { 'cf-mitigated' => ['challenge'] }, 403)
assert('detect_cf_mitigated_header', det[:waf] == true &&
       det[:markers].include?('header:cf-mitigated'), det.inspect)
det = runner_tmp.send(:detect_protection, 'merhaba dünya', {}, 200)
assert('detect_clean_response', det[:waf] == false && det[:challenge] == false && det[:markers].empty?)

# -- Runner: gerçek yerel HTTP ölçümü + zaman çizelgesi ----------------------
ok_server = StubHttpServer.new { |_path| [200, { 'Content-Type' => 'text/plain' }, 'ok'] }
begin
  pre = preflight_for(ok_server.port, stages: [2], duration: 1,
                      allow: allow_for(max_rps: 100, max_concurrency: 5, max_stage_duration_sec: 2,
                                       max_total_duration_sec: 4))
  assert('runner_preflight_ok', pre[:status] == 'ok', pre.inspect)
  runner = LH.build_runner(preflight: pre, run_id: 'run-ok-1')
  assert('runner_registered', LH.register_runner(runner).id == 'run-ok-1' && LH.runner('run-ok-1') == runner)
  result = runner.run
  stage = result[:stages][0]
  assert('runner_completed',
         result[:status] == 'completed' && result[:run_id] == 'run-ok-1' &&
         result[:target] == "http://127.0.0.1:#{ok_server.port}/" &&
         result[:host] == '127.0.0.1' && result[:simulated] == false &&
         result[:source] == 'controlled_load_harness' &&
         result[:protection_detected] == false, result.slice(:status, :run_id).inspect)
  assert('runner_real_http_measurements',
         result[:totals][:total_requests].to_i > 0 &&
         result[:totals][:responses].to_i == result[:totals][:total_requests].to_i &&
         result[:totals][:connection_errors].to_i == 0 &&
         result[:totals][:status_counts]['200'].to_i == result[:totals][:responses].to_i &&
         stage[:status] == 'completed' && stage[:total_requests].to_i > 0 &&
         stage[:latency][:avg_ms].is_a?(Numeric) && stage[:latency][:p95_ms].is_a?(Numeric) &&
         stage[:status_distribution]['200'].to_i == stage[:responses].to_i &&
         stage[:status_distribution].key?('429') && stage[:status_distribution].key?('503'),
         result[:totals].inspect)
  assert('runner_timeline_samples',
         result[:timeline].is_a?(Array) && !result[:timeline].empty? &&
         result[:timeline].all? { |s| s.key?(:at) && s.key?(:latency) && s.key?(:status_distribution) } &&
         ok_server.requests.length == result[:totals][:total_requests], result[:timeline].first.inspect)
  snap = runner.snapshot
  assert('runner_snapshot_final', snap[:status] == 'completed' && snap[:run_id] == 'run-ok-1' &&
         snap[:totals] == result[:totals] && snap[:stages_completed].length == 1)
  assert('runner_metrics_disabled_empty', result[:metrics][:enabled] == false &&
         Array(result[:metrics][:samples]).empty?)
  assert('runner_storeable', NetworkAnalyzer::EvidenceStore.recordable_result?(result) == true)
  assert('stop_missing_run', LH.stop_run('yok')[:status] == 'not_found')
ensure
  ok_server.stop
end

# -- Runner: WAF/CAPTCHA algılanınca aşama işaretlenir ve kalan atlanır -------
waf_server = StubHttpServer.new do |_path|
  [403, { 'Content-Type' => 'text/html' }, '<html><title>Attention Required! | Cloudflare</title><body>captcha</body></html>']
end
begin
  pre = preflight_for(waf_server.port, stages: [2, 2], duration: 2,
                      allow: allow_for(max_rps: 50, max_concurrency: 2, max_stages: 2,
                                       max_stage_duration_sec: 2, max_total_duration_sec: 4))
  runner = LH.build_runner(preflight: pre, run_id: 'run-waf-1')
  LH.register_runner(runner)
  result = runner.run
  assert('waf_protection_detected',
         result[:status] == 'completed' && result[:protection_detected] == true &&
         result[:protection_markers].any? { |m| m.start_with?('waf:') } &&
         result[:protection_markers].any? { |m| m.start_with?('challenge:') } &&
         result[:stopped_reason] == 'waf_or_captcha_detected', result.slice(:protection_detected, :protection_markers).inspect)
  assert('waf_stage_marked_and_remaining_skipped',
         result[:stages].length == 2 &&
         result[:stages][0][:status] == 'protection_detected' &&
         result[:stages][0][:protection_detected] == true &&
         result[:stages][0][:stopped_early] == true &&
         result[:stages][0][:stop_reason] == 'waf_or_captcha_detected' &&
         result[:stages][1][:status] == 'skipped' && result[:stages][1][:skipped] == true &&
         result[:stages][1][:skipped_reason] == 'waf_or_captcha_detected' &&
         result[:stages][1][:total_requests].to_i == 0,
         result[:stages].map { |s| [s[:status], s[:skipped]] }.inspect)
  assert('waf_evidence_markers_recorded',
         result[:stages][0][:protection_markers].any? &&
         result[:stages][0][:total_requests].to_i < 50, result[:stages][0].slice(:total_requests, :protection_markers).inspect)
ensure
  waf_server.stop
end

# -- Acil durdurma her an önceliklidir ---------------------------------------
stop_pre = LH.preflight(
  url: 'http://127.0.0.1:1/', stages: [1], stage_duration_sec: 10,
  consent: true, authorized: true, scope_check: ALLOW,
  allowlist: allow_for(max_rps: 50, max_concurrency: 2, max_stage_duration_sec: 10,
                       max_total_duration_sec: 10)
)
stop_pre = stop_pre.merge(stages: [{ concurrency: 1, duration_sec: 10 }], max_rps: 50)
stop_runner = LH.build_runner(preflight: stop_pre, run_id: 'run-stop-1')
LH.register_runner(stop_runner)
stop_thread = Thread.new { stop_runner.run }
sleep 0.25
emergency = LH.emergency_stop
started = Time.now
stop_thread.join(4.0)
elapsed = Time.now - started
snap = stop_runner.snapshot
assert('emergency_stop_prioritized',
       emergency[:status] == 'stopped' && emergency[:stopped].include?('run-stop-1') &&
       emergency[:count] >= 1 && emergency[:simulated] == false, emergency.inspect)
assert('emergency_stop_cancels_quickly',
       !stop_thread.alive? && snap[:status] == 'cancelled' &&
       snap[:stopped_reason] == 'emergency_stop' && elapsed < 1.0,
       "elapsed=#{elapsed.round(2)} status=#{snap[:status]} reason=#{snap[:stopped_reason]}")
assert('emergency_stop_no_runner_error', snap[:run_id] == 'run-stop-1' &&
       snap[:elapsed_sec].to_f < 5.0)

# -- Acil durdurma: yanıt vermeyen (bloklu okuma) uçta da hızlı iptal --------
hang_server = StubHttpServer.new do |_path|
  sleep 6
  [200, { 'Content-Type' => 'text/plain' }, 'geç']
end
begin
  hang_pre = LH.preflight(
    url: "http://127.0.0.1:#{hang_server.port}/", stages: [1], stage_duration_sec: 10,
    consent: true, authorized: true, scope_check: ALLOW,
    allowlist: allow_for(max_rps: 50, max_concurrency: 2, max_stage_duration_sec: 10,
                         max_total_duration_sec: 10)
  )
  hang_pre = hang_pre.merge(stages: [{ concurrency: 1, duration_sec: 10 }], max_rps: 50)
  hang_runner = LH.build_runner(preflight: hang_pre, run_id: 'run-stop-hang')
  LH.register_runner(hang_runner)
  hang_thread = Thread.new { hang_runner.run }
  wait_until = Time.now + 2.0
  sleep 0.02 until hang_server.requests.any? || Time.now >= wait_until
  assert('emergency_stop_hanging_request_started', hang_server.requests.any?)
  emergency_hang = LH.emergency_stop
  started = Time.now
  hang_thread.join(2.0)
  elapsed = Time.now - started
  hang_snap = hang_runner.snapshot
  requests_at_cancel = hang_server.requests.length
  sleep 0.25
  assert('emergency_stop_hanging_request_cancels_quickly',
         emergency_hang[:stopped].include?('run-stop-hang') && !hang_thread.alive? &&
         hang_snap[:status] == 'cancelled' &&
         hang_snap[:stopped_reason] == 'emergency_stop' && elapsed < 1.0,
         "elapsed=#{elapsed.round(2)} status=#{hang_snap[:status]} reason=#{hang_snap[:stopped_reason]}")
  assert('emergency_stop_no_new_requests_after_cancel',
         hang_server.requests.length == requests_at_cancel,
         "before=#{requests_at_cancel} after=#{hang_server.requests.length}")
ensure
  hang_server.stop
end

# -- stop_run aynı hızlı iptal garantisini tek koşu için de sağlar -----------
hang_server2 = StubHttpServer.new do |_path|
  sleep 6
  [200, { 'Content-Type' => 'text/plain' }, 'geç']
end
begin
  single_pre = LH.preflight(
    url: "http://127.0.0.1:#{hang_server2.port}/", stages: [1], stage_duration_sec: 10,
    consent: true, authorized: true, scope_check: ALLOW,
    allowlist: allow_for(max_rps: 50, max_concurrency: 2, max_stage_duration_sec: 10,
                         max_total_duration_sec: 10)
  )
  single_pre = single_pre.merge(stages: [{ concurrency: 1, duration_sec: 10 }], max_rps: 50)
  single_runner = LH.build_runner(preflight: single_pre, run_id: 'run-stop-single')
  LH.register_runner(single_runner)
  single_thread = Thread.new { single_runner.run }
  wait_until = Time.now + 2.0
  sleep 0.02 until hang_server2.requests.any? || Time.now >= wait_until
  stop_result = LH.stop_run('run-stop-single')
  started = Time.now
  single_thread.join(2.0)
  elapsed = Time.now - started
  single_snap = single_runner.snapshot
  assert('stop_run_cancels_quickly',
         stop_result[:status] == 'stop_requested' && !single_thread.alive? &&
         single_snap[:status] == 'cancelled' &&
         single_snap[:stopped_reason] == 'operator_emergency_stop' && elapsed < 1.0,
         "elapsed=#{elapsed.round(2)} status=#{single_snap[:status]} reason=#{single_snap[:stopped_reason]}")
ensure
  hang_server2.stop
end

# -- Prometheus/Grafana metrik okuma (yerel stub, allowlist) -----------------
metrics_server = StubHttpServer.new do |path|
  value = path.include?('node_memory') ? '71.25' : '42.5'
  body = JSON.generate('status' => 'success',
                       'data' => { 'result' => [{ 'metric' => {}, 'value' => [1_700_000_000, value] }] })
  [200, { 'Content-Type' => 'application/json' }, body]
end
begin
  cfg = { url: "http://127.0.0.1:#{metrics_server.port}" }
  m = LH.fetch_metrics(cfg)
  assert('fetch_metrics_real_values', m[:cpu_percent] == 42.5 && m[:memory_percent] == 71.25 &&
         m[:source] == 'prometheus_api' && m[:error].nil? && m[:at].to_s.length > 0, m.inspect)
  graf = LH.fetch_metrics(url: "http://127.0.0.1:#{metrics_server.port}", grafana_url: "http://127.0.0.1:#{metrics_server.port}")
  assert('fetch_metrics_grafana_source', graf[:source] == 'grafana_api' && graf[:cpu_percent] == 42.5)
  denied = LH.fetch_metrics(url: 'http://169.254.169.254')
  assert('fetch_metrics_blocked_metadata', denied[:error] == 'metrics_url_not_allowed' &&
         denied[:cpu_percent].nil? && denied[:memory_percent].nil?)
  denied2 = LH.fetch_metrics(url: 'http://10.0.0.5:9090')
  assert('fetch_metrics_not_allowlisted', denied2[:error] == 'metrics_url_not_allowed' &&
         denied2[:cpu_percent].nil?)
ensure
  metrics_server.stop
end

# -- Runner: enjekte metrikler aynı zaman çizelgesine eklenir ----------------
corr_server = StubHttpServer.new { |_path| [200, {}, 'ok'] }
begin
  fetched = []
  fetcher = lambda do |_cfg|
    fetched << Time.now.utc.iso8601
    { at: Time.now.utc.iso8601, cpu_percent: 12.5, memory_percent: 34.0, source: 'prometheus_api' }
  end
  pre = preflight_for(corr_server.port, stages: [1], duration: 1,
                      allow: allow_for(max_rps: 50, max_concurrency: 2, max_stage_duration_sec: 2,
                                       max_total_duration_sec: 4))
  runner = LH.build_runner(preflight: pre, run_id: 'run-metrics-1', metrics: { url: 'http://127.0.0.1:9090' },
                           metrics_fetcher: fetcher)
  LH.register_runner(runner)
  result = runner.run
  samples = Array(result[:metrics][:samples])
  assert('runner_metrics_correlated',
         result[:status] == 'completed' && result[:metrics][:enabled] == true &&
         samples.any? && fetched.any? &&
         samples.last[:cpu_percent] == 12.5 && samples.last[:memory_percent] == 34.0 &&
         result[:timeline].any?,
         result[:metrics].inspect)
  assert('runner_metrics_same_timeline_labels',
         samples.all? { |s| s[:at].to_s.length > 0 } &&
         result[:timeline].all? { |s| s[:at].to_s.length > 0 })
  assert('runner_metrics_denied_url_not_enabled',
         LH.build_runner(preflight: pre, metrics: { url: 'http://169.254.169.254' }).snapshot.dig(:metrics, :enabled) == false)
ensure
  corr_server.stop
  LH.reset!
end

# -- Sıfır istek / yanıtsız bağlantı hatası "completed" sayılmaz -----------
closed_pre = preflight_for(1, stages: [1], duration: 3,
                           allow: allow_for(max_rps: 20, max_concurrency: 2,
                                            max_stage_duration_sec: 4, max_total_duration_sec: 6))
closed_runner = LH.build_runner(preflight: closed_pre, run_id: 'run-closed-1')
LH.register_runner(closed_runner)
closed_result = closed_runner.run
assert('closed_port_not_completed',
       closed_result[:status] == 'failed' && closed_result[:reason] == 'no_http_responses' &&
       closed_result[:error].to_s.include?('bağlantı hatası') &&
       closed_result[:totals][:total_requests].to_i.positive? &&
       closed_result[:totals][:responses].to_i.zero? &&
       closed_result[:totals][:connection_errors].to_i == closed_result[:totals][:total_requests].to_i &&
       closed_result[:stages].first[:status] == 'failed' &&
       !closed_result[:note].to_s.include?('Tüm aşamalar') &&
       closed_result[:simulated] == false,
       closed_result.slice(:status, :reason, :totals, :note).inspect)
assert('closed_port_not_evidence',
       NetworkAnalyzer::EvidenceStore.recordable_result?(closed_result) == false,
       closed_result.slice(:status, :reason).inspect)
closed_snap = closed_runner.snapshot
assert('closed_port_snapshot_failure_fields',
       closed_snap[:status] == 'failed' && closed_snap[:reason] == 'no_http_responses' &&
       closed_snap[:error].to_s.include?('bağlantı hatası') &&
       closed_snap[:note].to_s.include?('tamamlanmış sayılmadı') &&
       closed_snap[:totals][:connection_errors].to_i.positive?,
       closed_snap.slice(:status, :reason, :error, :note).inspect)

zero_pre = preflight_for(1, stages: [1], duration: 1,
                         allow: allow_for(max_rps: 20, max_concurrency: 2,
                                          max_stage_duration_sec: 2, max_total_duration_sec: 4))
zero_pre = zero_pre.merge(stages: [{ concurrency: 1, duration_sec: 0 }], max_rps: 20)
zero_runner = LH.build_runner(preflight: zero_pre, run_id: 'run-zero-1')
LH.register_runner(zero_runner)
zero_result = zero_runner.run
assert('zero_requests_not_completed',
       zero_result[:status] == 'failed' && zero_result[:reason] == 'no_requests_attempted' &&
       zero_result[:totals][:total_requests].to_i.zero? &&
       zero_result[:totals][:responses].to_i.zero? &&
       zero_result[:totals][:connection_errors].to_i.zero? &&
       zero_result[:stages].first[:status] == 'failed' &&
       zero_result[:note].to_s.include?('tamamlanmış sayılmadı') &&
       NetworkAnalyzer::EvidenceStore.recordable_result?(zero_result) == false,
       zero_result.slice(:status, :reason, :totals, :note).inspect)
zero_snap = zero_runner.snapshot
assert('zero_requests_snapshot_failure_fields',
       zero_snap[:status] == 'failed' && zero_snap[:reason] == 'no_requests_attempted' &&
       zero_snap[:totals][:total_requests].to_i.zero?,
       zero_snap.slice(:status, :reason, :totals).inspect)
LH.reset!

puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
