# encoding: UTF-8
# test/passive_mitm_audit_test.rb
# Pasif / salt-okunur MITM denetimi birim testleri.
# Gerçek ağ trafiği değiştirilmez; ARP/gateway/DNS enjekte edilir,
# HTTPS testi yalnızca 127.0.0.1 üzerinde test içinde açılan TLS stub sunucusuna yapılır.
require 'openssl'
require 'socket'
require 'tmpdir'
require_relative '../lib/network_analyzer/passive_mitm_audit'
require_relative '../lib/network_analyzer/evidence_store'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

PM = NetworkAnalyzer::PassiveMitmAudit
PM.reset!

ALLOW = ->(_host, action) { action == 'mitm' }
DENY = ->(_host, _action) { false }
BOOM = ->(_host, _action) { raise 'scope engine down' }

def base_expectations(overrides = {})
  {
    loaded: true,
    expected_gateways: [],
    expected_dns: [],
    monitored_endpoints: [],
    monitor_interval_sec: 60
  }.merge(overrides)
end

# Basit yerel TLS stub sunucusu (yalnızca 127.0.0.1) - HEAD isteğine yanıt verir.
class StubTlsServer
  attr_reader :port

  def initialize(hsts: nil)
    @key = OpenSSL::PKey::RSA.new(2048)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 1
    cert.subject = OpenSSL::X509::Name.parse('/CN=localhost')
    cert.issuer = cert.subject
    cert.public_key = @key.public_key
    cert.not_before = Time.now - 3600
    cert.not_after = Time.now + 86_400
    ef = OpenSSL::X509::ExtensionFactory.new
    ef.subject_certificate = cert
    ef.issuer_certificate = cert
    cert.add_extension(ef.create_extension('subjectAltName', 'IP:127.0.0.1,DNS:localhost', false))
    cert.add_extension(ef.create_extension('basicConstraints', 'CA:FALSE', true))
    cert.sign(@key, OpenSSL::Digest.new('SHA256'))
    @cert = cert
    @hsts = hsts
    @server = TCPServer.new('127.0.0.1', 0)
    @port = @server.addr[1]
    @ctx = OpenSSL::SSL::SSLContext.new
    @ctx.cert = @cert
    @ctx.key = @key
    @running = true
    @thread = Thread.new do
      while @running
        begin
          tcp = @server.accept
        rescue IOError, Errno::EBADF
          break
        end
        Thread.new(tcp) do |sock|
          begin
            ssl = OpenSSL::SSL::SSLSocket.new(sock, @ctx)
            ssl.sync_close = true
            ssl.accept
            while (line = ssl.gets)
              break if line == "\r\n" || line == "\n"
            end
            resp = +"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n"
            resp << "Strict-Transport-Security: #{@hsts}\r\n" if @hsts
            resp << "\r\n"
            ssl.write(resp)
            ssl.flush
          rescue StandardError
            nil
          ensure
            ssl.close rescue nil
            sock.close rescue nil
          end
        end
      end
    end
  end

  def stop
    @running = false
    @server.close rescue nil
    @thread.join(1.0) rescue nil
    @thread.kill if @thread.alive?
  end
end

# -- Durum / beklenti yükleme ------------------------------------------------
st = PM.status
assert('status_passive_only', st[:available] == true && st[:passive_only] == true && st[:read_only] == true &&
       st[:no_traffic_modification] == true && st[:no_redirect] == true && st[:simulated] == false &&
       st[:config_loaded] == true, st.slice(:passive_only, :config_loaded).inspect)
assert('status_safety_note', st[:safety_note].include?('Trafik değiştirilmez') &&
       st[:safety_note].include?('ARP zehirlenmez'))
assert('status_checks', st[:checks].any? { |c| c.include?('ARP duplicate IP') } &&
       st[:checks].any? { |c| c.include?('HSTS') } &&
       st[:checks].any? { |c| c.include?('Sertifika') } &&
       st[:checks].any? { |c| c.include?('gateway') })

exp_missing = PM.load_expectations(path: File.expand_path('../config/yok_mitm.json', __dir__))
assert('expectations_missing_fail_closed', exp_missing[:loaded] == false &&
       exp_missing[:reason] == 'config_missing' && exp_missing[:expected_gateways] == [])

Dir.mktmpdir('mitm-exp') do |dir|
  bad = File.join(dir, 'bad.json')
  File.write(bad, '{bozuk')
  assert('expectations_invalid_json', PM.load_expectations(path: bad)[:loaded] == false &&
         PM.load_expectations(path: bad)[:reason].to_s.start_with?('invalid_json'))
  ok = File.join(dir, 'ok.json')
  File.write(ok, JSON.generate(
    'expected_gateways' => ['192.168.1.1'], 'expected_dns' => ['192.168.1.1', '1.1.1.1'],
    'monitored_endpoints' => [{ 'url' => 'https://127.0.0.1/status' }, 'https://127.0.0.1/'],
    'monitor_interval_sec' => 5
  ))
  loaded = PM.load_expectations(path: ok)
  assert('expectations_loaded_clamped_interval',
         loaded[:loaded] == true && loaded[:expected_gateways] == ['192.168.1.1'] &&
         loaded[:expected_dns] == ['192.168.1.1', '1.1.1.1'] &&
         loaded[:monitored_endpoints] == ['https://127.0.0.1/status', 'https://127.0.0.1/'] &&
         loaded[:monitor_interval_sec] == PM::MIN_MONITOR_INTERVAL, loaded.inspect)
end

# -- Engelli hedefler (fail-closed) ------------------------------------------
%w[169.254.169.254 ::ffff:169.254.169.254 ::ffff:127.0.0.1 fe80::1
   metadata.google.internal].each do |host|
  assert("blocked_host_#{host.gsub(/[^a-zA-Z0-9]/, '_')}", PM.blocked_host?(host) == true, host)
end
assert('allowed_host_not_blocked', PM.blocked_host?('127.0.0.1') == false)

# -- ARP ayrıştırma: duplicate IP -> birden çok MAC ---------------------------
arp_text = <<~ARP
  192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:01 REACHABLE
  192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:99 STALE
  192.168.1.10 dev eth0 lladdr aa:bb:cc:dd:ee:10 REACHABLE
  192.168.1.11 dev eth0  FAILED
  192.168.1.12 dev eth0 lladdr ff:ff:ff:ff:ff:ff PERMANENT
  192.168.1.13 dev eth0 lladdr 01:00:5e:00:00:01 PERMANENT
  Interface: 192.168.1.20 --- 0x5
    192.168.1.20          aa-bb-cc-dd-ee-20     dynamic
    192.168.1.20          aa-bb-cc-dd-ee-21     dynamic
    192.168.1.22          aa-bb-cc-dd-ee-22     dynamic
ARP
parsed = PM.parse_arp_table(arp_text)
assert('arp_duplicate_detected', parsed[:duplicate_count] == 2 &&
       parsed[:entries].length == 6, parsed.slice(:duplicate_count, :entries).inspect)
dup1 = parsed[:duplicates].find { |d| d[:ip] == '192.168.1.1' }
dup2 = parsed[:duplicates].find { |d| d[:ip] == '192.168.1.20' }
assert('arp_duplicate_macs', dup1 && dup1[:macs].sort == %w[AA:BB:CC:DD:EE:01 AA:BB:CC:DD:EE:99] &&
       dup2 && dup2[:macs].sort == %w[AA:BB:CC:DD:EE:20 AA:BB:CC:DD:EE:21],
       parsed[:duplicates].inspect)
assert('arp_ignores_incomplete_invalid_mac',
       parsed[:entries].none? { |e| e[:ip] == '192.168.1.11' || e[:ip] == '192.168.1.12' || e[:ip] == '192.168.1.13' } &&
       parsed[:duplicates].none? { |d| d[:ip] == '192.168.1.11' || d[:ip] == '192.168.1.12' })
assert('arp_no_duplicate', PM.parse_arp_table("192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n")[:duplicate_count] == 0)

# -- Gateway / DNS karşılaştırması --------------------------------------------
cmp_empty = PM.compare_network(actual_gateway: '192.168.1.1', dns_servers: ['192.168.1.1'],
                               expectations: base_expectations)
assert('compare_no_expectation_no_false_mismatch',
       cmp_empty[:gateway][:status] == 'not_configured' && cmp_empty[:gateway][:mismatch] == false &&
       cmp_empty[:dns][:status] == 'not_configured' && cmp_empty[:dns][:mismatch] == false,
       cmp_empty.inspect)
cmp_match = PM.compare_network(actual_gateway: '192.168.1.1', dns_servers: ['1.1.1.1', '192.168.1.1'],
                               expectations: base_expectations(expected_gateways: ['192.168.1.1'],
                                                               expected_dns: ['192.168.1.1', '1.1.1.1']))
assert('compare_match', cmp_match[:gateway][:status] == 'match' && cmp_match[:gateway][:mismatch] == false &&
       cmp_match[:dns][:status] == 'match' && cmp_match[:dns][:mismatch] == false)
cmp_mismatch = PM.compare_network(actual_gateway: '10.0.0.1', dns_servers: ['8.8.8.8'],
                                  expectations: base_expectations(expected_gateways: ['192.168.1.1'],
                                                                  expected_dns: ['192.168.1.1']))
assert('compare_mismatch', cmp_mismatch[:gateway][:status] == 'mismatch' && cmp_mismatch[:gateway][:mismatch] == true &&
       cmp_mismatch[:dns][:status] == 'mismatch' && cmp_mismatch[:dns][:mismatch] == true)
cmp_unknown = PM.compare_network(actual_gateway: nil, dns_servers: [],
                                 expectations: base_expectations(expected_gateways: ['192.168.1.1'],
                                                                 expected_dns: ['192.168.1.1']))
assert('compare_missing_actual_is_mismatch', cmp_unknown[:gateway][:mismatch] == true &&
       cmp_unknown[:dns][:mismatch] == true)

# -- HSTS ayrıştırma ----------------------------------------------------------
assert('hsts_empty', PM.parse_hsts(nil)[:present] == false && PM.parse_hsts('')[:max_age].nil?)
h = PM.parse_hsts('max-age=15552000; includeSubDomains; preload')
assert('hsts_full', h[:present] == true && h[:max_age] == 15_552_000 &&
       h[:include_subdomains] == true && h[:preload] == true, h.inspect)
h = PM.parse_hsts('max-age=100')
assert('hsts_short', h[:present] == true && h[:max_age] == 100 && h[:include_subdomains] == false)
assert('hsts_invalid_no_max_age', PM.parse_hsts('includeSubDomains')[:max_age].nil?)

# -- Gerçek HTTPS uç denetimi (yalnızca 127.0.0.1 TLS stub) -------------------
tls_server = StubTlsServer.new(hsts: nil)
begin
  probe = PM.probe_https_endpoint("https://127.0.0.1:#{tls_server.port}/", timeout: 3)
  types = probe[:findings].map { |f| f[:type] }
  assert('probe_completed_passive',
         probe[:status] == 'completed' && probe[:passive_only] == true &&
         probe[:certificate].is_a?(Hash) && probe[:certificate][:self_signed] == true &&
         probe[:hsts][:status] == 'checked' && probe[:hsts][:present] == false,
         probe.slice(:status, :tls_error, :http_status).inspect)
  assert('probe_self_signed_and_hsts_missing',
         types.include?('cert_self_signed') && types.include?('hsts_missing'),
         types.inspect)
  assert('probe_no_cert_verify_ajax_traffic_mutation', probe[:findings].all? { |f| f.key?(:observed_at) })
ensure
  tls_server.stop
end

tls_short = StubTlsServer.new(hsts: 'max-age=100')
begin
  probe = PM.probe_https_endpoint("https://127.0.0.1:#{tls_short.port}/", timeout: 3)
  types = probe[:findings].map { |f| f[:type] }
  assert('probe_hsts_short_max_age', probe[:hsts][:present] == true && probe[:hsts][:max_age] == 100 &&
         types.include?('hsts_short_max_age') && !types.include?('hsts_missing'), types.inspect)
ensure
  tls_short.stop
end

# -- Onay / kapsam / hedef kapıları -------------------------------------------
audit = []
cb = ->(payload) { audit << payload }
opts = { target: '127.0.0.1', consent: true, authorized: true, scope_check: ALLOW,
         expectations: base_expectations, arp_text: '', audit: cb }

r = PM.audit_once(**opts, consent: false)
assert('gate_consent_required', r[:status] == 'denied' && r[:reason] == 'consent_required' &&
       r[:simulated] == false && audit.last[:action] == 'mitm_audit' &&
       audit.last[:result][:status] == 'denied', r.inspect)
r = PM.audit_once(**opts, authorized: false)
assert('gate_authorized_required', r[:status] == 'denied' && r[:reason] == 'consent_required')
r = PM.audit_once(**opts, consent: 'false')
assert('gate_false_string_rejected', r[:reason] == 'consent_required')
r = PM.audit_once(**opts, target: '169.254.169.254')
assert('gate_metadata_blocked', r[:status] == 'denied' && r[:reason] == 'target_blocked')
r = PM.audit_once(**opts, target: '::ffff:127.0.0.1')
assert('gate_ipv4_mapped_blocked', r[:status] == 'denied' && r[:reason] == 'target_blocked')
r = PM.audit_once(**opts, scope_check: nil)
assert('gate_scope_check_unavailable', r[:status] == 'denied' && r[:reason] == 'scope_check_unavailable')
r = PM.audit_once(**opts, scope_check: DENY)
assert('gate_out_of_scope', r[:status] == 'denied' && r[:reason] == 'target_out_of_scope')
r = PM.audit_once(**opts, scope_check: BOOM)
assert('gate_scope_fail_closed', r[:status] == 'denied' && r[:reason] == 'target_out_of_scope')
r = PM.audit_once(**opts, endpoints: ['http://127.0.0.1:80/'])
assert('gate_endpoint_https_only', r[:status] == 'denied' && r[:reason] == 'invalid_endpoint')
r = PM.audit_once(**opts, endpoints: ['https://169.254.169.254/'])
assert('gate_endpoint_blocked', r[:status] == 'denied' && r[:reason] == 'endpoint_blocked')
assert('gate_endpoint_out_of_scope_on_second_host',
       PM.audit_once(**opts, endpoints: ['https://192.0.2.5/'],
                     scope_check: ->(h, a) { a == 'mitm' && h == '127.0.0.1' })[:reason] == 'endpoint_out_of_scope')
assert('gate_denied_findings_empty', audit.all? { |a| a[:result][:status] != 'completed' })
assert('denied_audit_entries', audit.any? { |a| a[:action] == 'mitm_audit' })

# -- audit_once: enjekte gözlemlerle bulgular + boyut sıralaması --------------
audit = []
cb = ->(payload) { audit << payload }
exp = base_expectations(expected_gateways: ['192.168.1.1'], expected_dns: ['192.168.1.1'])
probe_injected = lambda do |ep|
  {
    status: 'completed', url: ep, host: '127.0.0.1', port: 443,
    hsts: { present: false, status: 'checked' },
    findings: [
      { type: 'hsts_missing', severity: 'medium', target: '127.0.0.1', detail: 'HSTS yok' },
      { type: 'cert_hostname_mismatch', severity: 'high', target: '127.0.0.1', detail: 'Hostname uyuşmuyor' }
    ],
    observed_at: '2026-01-01T00:00:00Z', passive_only: true
  }
end
result = PM.audit_once(
  target: '127.0.0.1', endpoints: ['https://127.0.0.1/'], consent: true, authorized: true,
  scope_check: ALLOW, audit: cb, expectations: exp, arp_text: arp_text,
  gateway_provider: -> { '10.0.0.1' }, dns_provider: -> { ['8.8.8.8'] },
  http_probe: probe_injected, task_id: 'task-1'
)
assert('audit_completed_passive',
       result[:status] == 'completed' && result[:passive_only] == true && result[:read_only] == true &&
       result[:no_traffic_modification] == true && result[:no_redirect] == true &&
       result[:simulated] == false && result[:source] == 'passive_mitm_audit', result.slice(:status, :source).inspect)
types = result[:findings].map { |f| f[:type] }
assert('audit_arp_duplicates_found',
       result[:arp][:duplicate_count] == 2 && types.count('arp_duplicate_ip') == 2 &&
       result[:findings].select { |f| f[:type] == 'arp_duplicate_ip' }.all? { |f| f[:macs].length >= 2 },
       result[:arp].slice(:duplicate_count).inspect)
assert('audit_gateway_dns_mismatch',
       result[:gateway][:mismatch] == true && result[:gateway][:actual] == '10.0.0.1' &&
       result[:dns][:mismatch] == true && result[:dns][:servers] == ['8.8.8.8'] &&
       types.include?('gateway_mismatch') && types.include?('dns_mismatch'))
assert('audit_endpoint_findings_merged', types.include?('hsts_missing') && types.include?('cert_hostname_mismatch') &&
       result[:endpoints].length == 1 && result[:endpoints][0][:passive_only] == true)
assert('audit_findings_sorted_by_severity',
       result[:findings].map { |f| PM::SEVERITY_RANK[f[:severity].to_s] } ==
         result[:findings].map { |f| PM::SEVERITY_RANK[f[:severity].to_s] }.sort)
assert('audit_counts_consistent',
       result[:findings_count] == result[:findings].length &&
       result[:counts]['high'] == result[:findings].count { |f| f[:severity] == 'high' } &&
       result[:counts]['medium'] == result[:findings].count { |f| f[:severity] == 'medium' }, result[:counts].inspect)
assert('audit_endpoint_observed_at_filled',
       result[:findings].all? { |f| !f[:observed_at].to_s.empty? })
assert('audit_audited_completed', audit.any? { |a| a[:action] == 'mitm_audit' &&
       a[:result][:status] == 'completed' && a[:task_id] == 'task-1' && a[:result][:findings_count] == result[:findings_count] })
assert('audit_storeable', NetworkAnalyzer::EvidenceStore.recordable_result?(result) == true)

# Eşleşen gateway/DNS ve beklentisiz uç: sahte bulgu üretilmez
match_result = PM.audit_once(
  target: '127.0.0.1', endpoints: [], consent: true, authorized: true, scope_check: ALLOW,
  expectations: base_expectations(expected_gateways: ['192.168.1.1'], expected_dns: ['192.168.1.1']),
  arp_text: "192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n",
  gateway_provider: -> { '192.168.1.1' }, dns_provider: -> { ['192.168.1.1'] }
)
assert('audit_clean_observation_no_findings', match_result[:status] == 'completed' &&
       match_result[:findings_count] == 0 && match_result[:gateway][:status] == 'match' &&
       match_result[:dns][:status] == 'match' &&
       match_result[:note].include?('"güvenli" hükmü değildir'), match_result[:note])

# -- Periyodik izleyici (monitor) ---------------------------------------------
PM.reset!
audit = []
cb = ->(payload) { audit << payload }
mon_opts = {
  consent: true, authorized: true, target: '127.0.0.1',
  scope_check: ALLOW, audit: cb, expectations: base_expectations,
  arp_text: "192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n" \
            "192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:02 STALE\n",
  gateway_provider: -> { '192.168.1.1' }, dns_provider: -> { [] },
  http_probe: ->(_ep) { raise 'çağrılmamalı' }, min_interval: 0.05
}
r = PM.start_monitor(**mon_opts, consent: false)
assert('monitor_consent_required', r[:status] == 'denied' && r[:reason] == 'consent_required')
r = PM.start_monitor(**mon_opts, target: '169.254.169.254')
assert('monitor_metadata_blocked', r[:status] == 'denied' && r[:reason] == 'target_blocked')
r = PM.start_monitor(**mon_opts, scope_check: nil)
assert('monitor_scope_check_unavailable', r[:status] == 'denied' && r[:reason] == 'scope_check_unavailable')
r = PM.start_monitor(**mon_opts, scope_check: DENY)
assert('monitor_out_of_scope', r[:status] == 'denied' && r[:reason] == 'target_out_of_scope')

seen = []
started = PM.start_monitor(**mon_opts, interval: 0.05, on_result: ->(res) { seen << res })
assert('monitor_started', started[:status] == 'started' && started[:passive_only] == true &&
       started[:no_traffic_modification] == true && started[:interval_sec].to_f <= 0.1 &&
       started[:simulated] == false, started.inspect)
deadline = Time.now + 3.0
sleep 0.05 while seen.empty? && Time.now < deadline
assert('monitor_runs_passive_audit', !seen.empty? && seen.all? { |s| s[:status] == 'completed' && s[:passive_only] == true },
       "seen=#{seen.length}")
sleep 0.05
mon_state = PM.monitor_status
assert('monitor_status_active', mon_state[:active] == true && mon_state[:runs].to_i >= 1 &&
       mon_state[:last_findings_count].to_i >= 1 && mon_state[:simulated] == false, mon_state.inspect)
again = PM.start_monitor(**mon_opts, interval: 0.05)
assert('monitor_already_running', again[:status] == 'already_running')
stopped = PM.stop_monitor(audit: cb)
assert('monitor_stopped', stopped[:status] == 'stopped' && stopped[:simulated] == false &&
       PM.monitor_status[:active] == false)
assert('monitor_stop_audited', audit.any? { |a| a[:action] == 'mitm_monitor_stop' &&
       a[:result][:status] == 'stopped' })
assert('monitor_not_running_again', PM.stop_monitor[:status] == 'not_running')
assert('monitor_audit_entries', audit.any? { |a| a[:action] == 'mitm_monitor' && a[:result][:status] == 'started' })
PM.reset!

puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
