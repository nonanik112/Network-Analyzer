# encoding: UTF-8
# test/auxiliary_authorization_test.rb
# Aux (özellikle dos_synflood) ve Flood/DDoS rotalarının consent=true +
# authorized=true + AuthzScope kapısını thread/paket aktivitesinden önce
# uyguladığını doğrular. Dış ağa çıkılmaz; reddedilen yollarda gerçek paket
# veya worker oluşmadığı spy/sayaç ve audit kaydıyla kanıtlanır.
require 'tmpdir'
require 'fileutils'
require 'json'
require 'rack/mock'

TEST_TMP = Dir.mktmpdir('netanalyzer_aux_auth')
at_exit do
  FileUtils.remove_entry(TEST_TMP) if defined?(TEST_TMP) && TEST_TMP && File.directory?(TEST_TMP)
end
SCOPE_PATH = File.join(TEST_TMP, 'scope.json')
AUDIT_PATH = File.join(TEST_TMP, 'audit.jsonl')
File.write(SCOPE_PATH, JSON.pretty_generate(
  engagement: 'aux-auth-unit-test',
  operator: 'unit-test',
  authorized_at: '2026-01-01T00:00:00Z',
  expires_at: '',
  targets: ['92.45.62.51', '127.0.0.1'],
  allowed_actions: %w[scan vuln flood]
))
ENV['NETANALYZER_SCOPE_FILE'] = SCOPE_PATH
ENV['NETANALYZER_AUDIT_FILE'] = AUDIT_PATH

require_relative '../lib/network_analyzer/dashboard_server'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

DS = NetworkAnalyzer::DashboardServer
AUDIT_PATH_REF = AUDIT_PATH
app = Rack::MockRequest.new(DS)

def post_json(app, path, body)
  response = app.post(path, 'CONTENT_TYPE' => 'application/json', input: JSON.generate(body))
  parsed = begin
    JSON.parse(response.body)
  rescue StandardError
    {}
  end
  [response, parsed]
end

def audit_entries
  return [] unless File.file?(AUDIT_PATH_REF)
  File.readlines(AUDIT_PATH_REF, chomp: true).reject(&:empty?).filter_map do |line|
    JSON.parse(line)
  rescue StandardError
    nil
  end
end

def active_scan_ids
  DS::STATE_MUTEX.synchronize { DS::STATE[:active_scans].keys.dup }
end

def wait_until(timeout = 1.5)
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
  loop do
    return true if yield
    return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
    sleep 0.01
  end
end

calls = { run_aux: 0, syn_flood: 0, run_flood: 0, threads: 0 }

# ── 1) Defense-in-depth: doğrudan run_auxiliary / syn_flood onaysız çalışmaz ─
orig_run_aux = DS.method(:run_auxiliary)
orig_syn_flood = DS.method(:syn_flood)

DS.define_singleton_method(:syn_flood) do |*args, **kwargs|
  calls[:syn_flood] += 1
  orig_syn_flood.call(*args, **kwargs)
end

direct_run = DS.run_auxiliary(:dos_synflood, '92.45.62.51', {})
assert('direct_run_auxiliary_denied_without_consent',
       direct_run[:status] == 'denied' && direct_run[:reason] == 'consent_required' &&
       direct_run[:error] == 'consent_required' && direct_run[:data] == [] &&
       calls[:syn_flood].zero?,
       direct_run.inspect)

direct_syn_before = calls[:syn_flood]
direct_syn = DS.syn_flood('92.45.62.51', 80, 0.05, nil)
assert('direct_syn_flood_denied_without_consent',
       direct_syn[:status] == 'denied' && direct_syn[:reason] == 'consent_required' &&
       direct_syn[:packets_sent].zero? && calls[:syn_flood] == direct_syn_before + 1,
       direct_syn.inspect)

# ── 2) Rota kapıları: tüm Aux modülleri onaysız reddedilir ──────────────────
captured_aux = []
DS.define_singleton_method(:run_auxiliary) do |*args, **kwargs|
  calls[:run_aux] += 1
  mod, tgt, opts = args
  captured_aux << { module: mod, target: tgt, options: opts }
  {
    module: mod, target: tgt, task_id: opts.is_a?(Hash) ? opts[:task_id] : nil,
    status: 'completed', data: [{ ok: true }], start_time: Time.now.to_f,
    end_time: Time.now.to_f, duration: 0.0
  }
end

orig_run_flood = DS.method(:run_flood)
DS.define_singleton_method(:run_flood) do |*args, **kwargs|
  calls[:run_flood] += 1
  orig_run_flood.call(*args, **kwargs)
end

before_scans = active_scan_ids
before_jobs = DS::FLOOD_JOBS_MUTEX.synchronize { DS::FLOOD_JOBS.keys.dup }
audit_count_before = audit_entries.length
expected_denials = 0

res, body = post_json(app, '/api/msf',
                      target: '92.45.62.51', consent: false, authorized: false,
                      options: { scan_type: 'dos_synflood', port: 80, duration: 1 })
expected_denials += 1
assert('msf_dos_synflood_consent_false_rejected',
       res.status == 200 && body['status'] == 'denied' &&
       body['reason'] == 'consent_required' && body['error'] == 'consent_required' &&
       body['simulated'] == false && body['task_id'].nil? && body['job_id'].nil?,
       body.inspect)

[['consent_true_authorized_false', true, false],
 ['consent_false_authorized_true', false, true],
 ['consent_string_false', 'false', true],
 ['consent_missing', nil, nil]].each do |label, consent_value, authorized_value|
  payload = {
    target: '92.45.62.51', consent: consent_value, authorized: authorized_value,
    options: { scan_type: 'dos_synflood' }
  }
  payload.delete(:consent) if consent_value.nil?
  payload.delete(:authorized) if authorized_value.nil?
  _, denied = post_json(app, '/api/msf', payload)
  expected_denials += 1
  assert("msf_dos_synflood_#{label}_rejected",
         denied['status'] == 'denied' && denied['reason'] == 'consent_required' &&
         denied['error'] == 'consent_required' && denied['task_id'].nil?,
         denied.inspect)
end

%w[dos synflood scanner_port port scanner_smb smb scanner_ssh ssh gather_dns dns vuln].each do |mod|
  _, denied = post_json(app, '/api/msf',
                        target: '92.45.62.51', consent: false, authorized: false,
                        options: { scan_type: mod })
  expected_denials += 1
  assert("msf_module_#{mod}_consent_required",
         denied['status'] == 'denied' && denied['reason'] == 'consent_required',
         denied.inspect)
end

[['dos_synflood', 'dos_synflood'], ['dos', 'dos_synflood'], ['synflood', 'dos_synflood'],
 ['scanner_port', 'scanner_port'], ['scanner_smb', 'scanner_smb'],
 ['scanner_ssh', 'scanner_ssh'], ['gather_dns', 'gather_dns']].each do |raw_mod, canonical|
  _, denied = post_json(app, '/api/metasploit/auxiliary',
                        target: '92.45.62.51', module: raw_mod,
                        consent: false, authorized: false)
  expected_denials += 1
  assert("legacy_aux_#{raw_mod}_consent_required",
         denied['status'] == 'denied' && denied['reason'] == 'consent_required' &&
         denied['error'] == 'consent_required' && denied['task_id'].nil?,
         denied.inspect)
  assert("legacy_aux_#{raw_mod}_canonical_module",
         denied['module'].to_s == canonical, denied.inspect)
end

# Yetki onayı olsa bile kapsam dışı hedef reddedilir.
[['/api/msf', { target: '198.51.100.23', consent: true, authorized: true,
                options: { scan_type: 'dos_synflood' } }],
 ['/api/metasploit/auxiliary', { target: '198.51.100.23', module: 'dos_synflood',
                                 consent: true, authorized: true }]].each do |path, payload|
  _, denied = post_json(app, path, payload)
  expected_denials += 1
  assert("#{path}_out_of_scope_rejected",
         denied['status'] == 'denied' && denied['reason'] == 'target_out_of_scope' &&
         denied['error'] == 'target_out_of_scope' && denied['simulated'] == false &&
         denied['detail'].to_s.include?('target_out_of_scope') &&
         denied['task_id'].nil?,
         denied.inspect)
end

# Flood/DDoS rotası da aynı açık onay + kapsam kapısına sahip olmalı.
[['false_false', false, false], ['true_false', true, false],
 ['false_true', false, true], ['string_false', 'false', true]].each do |label, c, a|
  _, denied = post_json(app, '/api/flood/start',
                        target: '92.45.62.51', type: 'tcp_syn', duration: 1, intensity: 5,
                        consent: c, authorized: a)
  expected_denials += 1
  assert("flood_start_#{label}_consent_required",
         denied['status'] == 'denied' && denied['reason'] == 'consent_required' &&
         denied['error'] == 'consent_required' && denied['simulated'] == false &&
         denied['job_id'].nil? && denied['task_id'].nil?,
         denied.inspect)
end

_, flood_scope_denied = post_json(app, '/api/flood/start',
                                  target: '198.51.100.23', type: 'tcp_syn', duration: 1,
                                  intensity: 5, consent: true, authorized: true)
expected_denials += 1
assert('flood_start_out_of_scope_rejected',
       flood_scope_denied['status'] == 'denied' &&
       flood_scope_denied['reason'] == 'target_out_of_scope' &&
       flood_scope_denied['error'] == 'target_out_of_scope' &&
       flood_scope_denied['simulated'] == false && flood_scope_denied['job_id'].nil?,
       flood_scope_denied.inspect)

sleep 0.15
assert('denied_routes_never_invoked_aux_or_syn_flood',
       calls[:run_aux].zero? && calls[:syn_flood] == direct_syn_before + 1,
       calls.inspect)
assert('denied_routes_never_invoked_run_flood', calls[:run_flood].zero?, calls.inspect)
assert('denied_routes_left_no_active_scans_or_flood_jobs',
       active_scan_ids == before_scans &&
       DS::FLOOD_JOBS_MUTEX.synchronize { DS::FLOOD_JOBS.keys.dup } == before_jobs,
       "active=#{active_scan_ids.inspect} jobs=#{DS::FLOOD_JOBS_MUTEX.synchronize { DS::FLOOD_JOBS.keys }.inspect}")

new_audits = audit_entries[audit_count_before..] || []
assert('denied_attempts_audited',
       new_audits.length == expected_denials &&
       new_audits.all? { |e| e.dig('result', 'status') == 'denied' },
       "expected=#{expected_denials} actual=#{new_audits.length}")
assert('flood_consent_denial_audited',
       new_audits.any? do |e|
         e['event'] == 'flood_start' && e['target'] == '92.45.62.51' &&
           e.dig('result', 'reason') == 'consent_required'
       end,
       new_audits.select { |e| e['event'] == 'flood_start' }.inspect)
assert('aux_dos_synflood_denial_audited',
       new_audits.any? do |e|
         e['event'] == 'auxiliary_run' && e['target'] == '92.45.62.51' &&
           e.dig('result', 'reason') == 'consent_required' &&
           e.dig('result', 'action') == 'flood' &&
           e.dig('result', 'module') == 'dos_synflood'
       end,
       new_audits.select { |e| e['event'] == 'auxiliary_run' }.last(3).inspect)

# ── 3) Doğru onay + kapsam: gate geçirir, thread yalnız sonra başlar ────────
allowed_audit_before = audit_entries.length
res, allowed = post_json(app, '/api/msf',
                         target: '127.0.0.1', consent: true, authorized: true,
                         options: { scan_type: 'dos_synflood', port: 80, duration: 1 })
allowed_task_id = allowed['task_id']
wait_ok = wait_until(1.5) { captured_aux.any? { |c| c[:options].is_a?(Hash) && c[:options][:task_id] == allowed_task_id } }
wait_cleaned = wait_until(1.5) { !active_scan_ids.include?(allowed_task_id) }
allowed_capture = captured_aux.find { |c| c[:options].is_a?(Hash) && c[:options][:task_id] == allowed_task_id }
stored_allowed = DS::STATE_MUTEX.synchronize { DS::STATE[:auxiliary_results][allowed_task_id.to_s] }
assert('msf_authorized_dos_synflood_starts',
       res.status == 200 && allowed['status'] == 'started' && allowed['module'].to_s == 'dos_synflood' &&
       allowed_task_id && wait_ok && wait_cleaned,
       allowed.inspect)
assert('msf_authorized_passes_consent_and_scope_to_worker',
       allowed_capture && allowed_capture[:target] == '127.0.0.1' &&
       allowed_capture[:options][:consent] == true && allowed_capture[:options][:authorized] == true,
       allowed_capture.inspect)
assert('msf_authorized_result_recorded_completed',
       stored_allowed && stored_allowed[:status] == 'completed',
       stored_allowed.inspect)
allowed_audit = audit_entries[allowed_audit_before..] || []
assert('msf_authorized_allowed_attempt_audited',
       allowed_audit.any? do |e|
         e['event'] == 'auxiliary_run' && e.dig('result', 'status') == 'allowed' &&
           e.dig('result', 'module') == 'dos_synflood' && e.dig('result', 'action') == 'flood'
       end,
       allowed_audit.inspect)

DS::STATE_MUTEX.synchronize { DS::STATE[:auxiliary_results].delete(allowed_task_id.to_s) if allowed_task_id }

# Legacy route de onaylı istekte worker'ı başlatır.
legacy_before = captured_aux.length
res, legacy_allowed = post_json(app, '/api/metasploit/auxiliary',
                                target: '127.0.0.1', module: 'dos_synflood',
                                consent: true, authorized: true,
                                options: { port: 80, duration: 1 })
legacy_wait = wait_until(1.5) { captured_aux.length > legacy_before }
legacy_capture = captured_aux.last
assert('legacy_aux_authorized_starts_worker',
       res.status == 200 && legacy_allowed['status'] == 'running' &&
       legacy_allowed['module'].to_s == 'dos_synflood' && legacy_wait &&
       legacy_capture[:module] == :dos_synflood &&
       legacy_capture[:options][:consent] == true && legacy_capture[:options][:authorized] == true,
       "#{legacy_allowed.inspect} capture=#{legacy_capture.inspect}")
sleep 0.05

# Flood/DDoS onaylı istekte run_flood'u çağırır (stub ile gerçek paket yok).
DS.define_singleton_method(:run_flood) do |*args, **kwargs|
  calls[:run_flood] += 1
  { status: 'completed', packets_sent: 0 }
end
flood_before = calls[:run_flood]
res, flood_allowed = post_json(app, '/api/flood/start',
                               target: '127.0.0.1', type: 'tcp_syn', duration: 1, intensity: 5,
                               consent: true, authorized: true)
flood_job_id = flood_allowed['job_id']
assert('flood_start_authorized_starts',
       res.status == 200 && flood_allowed['status'] == 'started' && flood_job_id &&
       calls[:run_flood] == flood_before + 1,
       "#{flood_allowed.inspect} calls=#{calls.inspect}")
DS::STATE_MUTEX.synchronize { DS::STATE[:active_scans].delete(flood_job_id) if flood_job_id }

puts $fails.zero? ? "\nTüm Aux/Flood yetki kapısı testleri geçti." : "\nBaşarısız: #{$fails}"
exit($fails.zero? ? 0 : 1)
