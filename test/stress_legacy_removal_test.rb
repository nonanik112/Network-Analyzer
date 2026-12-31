# encoding: UTF-8
# test/stress_legacy_removal_test.rb
# Eski Load Test / stress widget'ının ve eski /api/test/stress, /api/stress
# uçlarının kaldırıldığını; kaldırılan uçların 410 Gone ile hiçbir worker,
# istek veya kanıt üretmeden fail-closed reddettiğini doğrular.
# Ayrıca RAMP (/api/loadtest/*) için 92.45.62.51 hedefinin allowlist dışı
# olduğu için gerçek trafik göndermeden reddedildiğini ve loopback kapalı
# porta yapılan gerçek denemenin "completed" değil "failed" raporlandığını,
# kanıt havuzuna yazılmadığını doğrular. Dış ağa çıkılmaz.
require 'tmpdir'
require 'fileutils'
require 'json'
require 'rack/mock'

TEST_TMP = Dir.mktmpdir('netanalyzer_stress_legacy')
at_exit do
  FileUtils.remove_entry(TEST_TMP) if defined?(TEST_TMP) && TEST_TMP && File.directory?(TEST_TMP)
end
SCOPE_PATH = File.join(TEST_TMP, 'scope.json')
AUDIT_PATH = File.join(TEST_TMP, 'audit.jsonl')
File.write(SCOPE_PATH, JSON.pretty_generate(
  engagement: 'stress-legacy-removal-test',
  operator: 'unit-test',
  authorized_at: '2026-01-01T00:00:00Z',
  expires_at: '',
  targets: ['92.45.62.51', '127.0.0.1'],
  allowed_actions: %w[loadtest flood scan vuln]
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

ROOT = File.expand_path('..', __dir__)
def read_utf8(rel)
  path = File.join(ROOT, rel)
  File.file?(path) ? File.read(path, encoding: 'UTF-8') : ''
end

DS = NetworkAnalyzer::DashboardServer
LH = NetworkAnalyzer::LoadHarness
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

def get_json(app, path)
  response = app.get(path)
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

def wait_until(timeout = 6.0)
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
  loop do
    return true if yield
    return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
    sleep 0.05
  end
end

def state_snapshot
  DS::STATE_MUTEX.synchronize do
    {
      active: (DS::STATE[:active_scans] || {}).keys.sort,
      stress: (DS::STATE[:stress_results] || {}).keys.sort,
      load_runs: (DS::STATE[:load_harness_runs] || {}).keys.sort
    }
  end
end

# -- 1) Eski widget ve çağrıları arayüz/JS'den tamamen kaldırıldı ------------
index = read_utf8('views/index.erb')
app_js = read_utf8('public/js/app.js')
defense_js = read_utf8('public/js/defense_suite.js')

assert('index_ramp_panel_present',
       %w[defense-load-panel load-url load-stages load-stage-duration load-consent
          load-authorized load-preflight-btn load-start-btn load-stop-btn load-emergency-btn
          load-status load-result].all? { |id| index.include?(%(id="#{id}")) })
assert('index_legacy_load_widget_removed',
       %w[stress-url stress-duration stress-threads stress-btn stress-stop-btn
          stress-rps stress-avg stress-total stress-errors stress-console doStressTest
          stopStressTest].none? { |token| index.include?(token) })
assert('app_js_legacy_stress_calls_removed',
       !app_js.include?('/api/test/stress') && !app_js.include?('doStressTest') &&
       !app_js.include?('stopStressTest') && !app_js.include?('handleStressComplete') &&
       !app_js.include?('handleStressProgress') && !app_js.include?('stress-console'))
assert('defense_js_ramp_flow_intact',
       defense_js.include?('/api/loadtest/start') && defense_js.include?('/api/loadtest/preflight') &&
       defense_js.include?('window.startLoadHarness') && defense_js.include?('snap.reason') &&
       defense_js.include?('snap.error'))

# -- 2) Eski uçlar 410 Gone; hiçbir istek/worker/kayıt/kanıt üretmez ---------
DS::STATE_MUTEX.synchronize do
  DS::STATE[:active_scans] ||= {}
  DS::STATE[:stress_results] ||= {}
  DS::STATE[:load_harness_runs] ||= {}
end
LH.reset!
before_state = state_snapshot
audit_before = audit_entries.length
evidence_before = DS::STATE_MUTEX.synchronize do
  (DS::STATE[:evidence] || {}).transform_values { |rows| Array(rows).length }
end
removed_statuses = []

legacy_cases = [
  ['/api/test/stress', { target: '92.45.62.51', duration: 5, threads: 5, consent: true, authorized: true }],
  ['/api/test/stress', { target: '92.45.62.51', duration: 5, threads: 5, consent: false, authorized: false }],
  ['/api/test/stress', { target: '127.0.0.1', duration: 1, threads: 1 }],
  ['/api/stress', { target: '92.45.62.51', options: { duration: 1, threads: 1, protocol: 'TCP', port: 80 }, consent: true, authorized: true }],
  ['/api/stress', { target: '92.45.62.51', options: { duration: 1, threads: 1, protocol: 'TCP', port: 80 }, consent: false, authorized: false }]
]

legacy_cases.each_with_index do |(path, payload), idx|
  res, body = post_json(app, path, payload)
  removed_statuses << res.status
  assert("legacy_post_removed_#{idx}",
         res.status == 410 && body['status'] == 'removed' &&
         body['reason'] == 'legacy_stress_endpoint_removed' &&
         body['error'] == 'legacy_stress_endpoint_removed' &&
         body['use'] == '/api/loadtest/start' && body['simulated'] == false &&
         !body.key?('task_id') && !body.key?('job_id'),
         "http=#{res.status} body=#{body.inspect}")
end

res, body = get_json(app, '/api/test/stress/status/abc123')
assert('legacy_status_removed',
       res.status == 410 && body['status'] == 'removed' &&
       body['reason'] == 'legacy_stress_endpoint_removed' &&
       body['task_id'] == 'abc123' && body['simulated'] == false,
       "http=#{res.status} body=#{body.inspect}")

res, body = post_json(app, '/api/test/stress/cancel/abc123', {})
assert('legacy_cancel_removed',
       res.status == 410 && body['status'] == 'removed' &&
       body['reason'] == 'legacy_stress_endpoint_removed' &&
       body['task_id'] == 'abc123' && body['simulated'] == false,
       "http=#{res.status} body=#{body.inspect}")

after_legacy_state = state_snapshot
assert('legacy_routes_no_state_or_workers',
       after_legacy_state == before_state &&
       (DS::STATE_MUTEX.synchronize { DS::STATE[:stress_results].empty? }),
       "before=#{before_state.inspect} after=#{after_legacy_state.inspect}")
evidence_after_legacy = DS::STATE_MUTEX.synchronize do
  (DS::STATE[:evidence] || {}).transform_values { |rows| Array(rows).length }
end
assert('legacy_routes_no_audit_or_evidence',
       audit_entries.length == audit_before && evidence_after_legacy == evidence_before,
       "audit=#{audit_before}->#{audit_entries.length}")

source = read_utf8('lib/network_analyzer/dashboard_server.rb')
assert('dashboard_legacy_tombstone_markers',
       source.include?('LEGACY_STRESS_REMOVED') &&
       source.include?('legacy_stress_endpoint_removed') &&
       !source.include?("broadcast('stress_complete'") &&
       !source.include?("broadcast('stress_progress'"))

# -- 3) 92.45.62.51: RAMP allowlist dışı -> gerçek trafik yok ----------------
authz_before = audit_entries.length
res, body = post_json(app, '/api/loadtest/preflight',
                      url: 'http://92.45.62.51/', stages: [1], stage_duration_sec: 1,
                      consent: true, authorized: true)
assert('ramp_9245_denied_not_allowlisted',
       res.status == 200 && body['status'] == 'denied' &&
       body['reason'] == 'target_not_allowlisted' &&
       body['error'] == 'target_not_allowlisted' &&
       body['target'] == '92.45.62.51' && body['simulated'] == false &&
       !body.key?('stages'),
       body.inspect)

res, body = post_json(app, '/api/loadtest/start',
                      url: 'http://92.45.62.51/', stages: [1], stage_duration_sec: 1,
                      consent: true, authorized: true)
assert('ramp_9245_start_denied_no_run',
       res.status == 200 && body['status'] == 'denied' &&
       body['reason'] == 'target_not_allowlisted' &&
       !body.key?('run_id') && !body.key?('task_id') && body['simulated'] == false,
       body.inspect)
assert('ramp_9245_no_state_or_workers',
       state_snapshot == before_state,
       "before=#{before_state.inspect} after=#{state_snapshot.inspect}")
new_authz = audit_entries[authz_before..] || []
assert('ramp_9245_denials_audited',
       new_authz.length >= 2 &&
       new_authz.all? { |e| e['target'] == '92.45.62.51' && e.dig('result', 'status') == 'denied' },
       new_authz.inspect)

res, body = post_json(app, '/api/loadtest/preflight',
                      url: 'http://92.45.62.51/', stages: [1], stage_duration_sec: 1,
                      consent: false, authorized: false)
assert('ramp_9245_consent_required',
       body['status'] == 'denied' && body['reason'] == 'consent_required',
       body.inspect)

# -- 4) Loopback kapalı port: gerçek bağlantı denemesi var, HTTP yanıtı yok --
# Bu yol yalnızca 127.0.0.1 üzerinde denenir; 0/0/0 "Tamamlandı" denmez.
res, started = post_json(app, '/api/loadtest/start',
                         url: 'http://127.0.0.1:1/', stages: [1], stage_duration_sec: 3,
                         consent: true, authorized: true)
run_id = started['run_id']
assert('ramp_loopback_closed_started',
       res.status == 200 && started['status'] == 'started' && run_id &&
       started['simulated'] == false,
       started.inspect)

final_snap = nil
poll_ok = wait_until(10.0) do
  next false unless run_id
  _, snap = get_json(app, "/api/loadtest/run/#{run_id}")
  if snap && !%w[queued running].include?(snap['status'].to_s)
    final_snap = snap
    true
  else
    false
  end
end
stored = wait_until(3.0) do
  row = DS::STATE_MUTEX.synchronize { (DS::STATE[:load_harness_runs] || {})[run_id] }
  !row.nil?
end
stored_run = DS::STATE_MUTEX.synchronize { (DS::STATE[:load_harness_runs] || {})[run_id] }
totals = (final_snap || {}).fetch('totals', {}) || {}

assert('ramp_closed_port_not_completed',
       poll_ok && final_snap &&
       final_snap['status'] == 'failed' &&
       final_snap['reason'] == 'no_http_responses' &&
       final_snap['error'].to_s.include?('bağlantı hatası') &&
       totals['total_requests'].to_i.positive? &&
       totals['responses'].to_i.zero? &&
       totals['connection_errors'].to_i == totals['total_requests'].to_i &&
       final_snap['simulated'] == false &&
       final_snap['note'].to_s.include?('tamamlanmış sayılmadı'),
       final_snap.inspect)
assert('ramp_closed_port_snapshot_has_failure_fields',
       final_snap && final_snap['reason'] == 'no_http_responses' &&
       final_snap['error'] && final_snap['note'],
       final_snap.inspect)
assert('ramp_closed_port_stored_not_completed',
       stored && stored_run && stored_run[:status] == 'failed' &&
       stored_run[:reason] == 'no_http_responses' &&
       NetworkAnalyzer::EvidenceStore.recordable_result?(stored_run) == false,
       stored_run.inspect)

sleep 0.2
evidence_rows = DS::STATE_MUTEX.synchronize do
  rows = ((DS::STATE[:evidence] || {})['tests'] || [])
  rows.select { |row| row.is_a?(Hash) && row.dig(:data, :run_id).to_s == run_id.to_s }
end
assert('ramp_failed_run_not_recorded_as_evidence', evidence_rows.empty?, evidence_rows.inspect)

DS::STATE_MUTEX.synchronize do
  DS::STATE[:load_harness_runs].delete(run_id) if run_id
end
LH.reset!

puts $fails.zero? ? "\nTüm eski stress kaldırma / RAMP güvenlik testleri geçti." : "\nBaşarısız: #{$fails}"
exit($fails.zero? ? 0 : 1)
