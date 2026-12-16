# test/shannon_e2e_test.rb
# ShannonRunner uçtan uca yaşam döngüsü testi — sahte CLI ile.
# Gerçek Shannon/Docker/LLM çağrılmaz; gerçek süreç başlatma, canlı çıktı,
# iptal, artefakt toplama, SARIF → bulgu ve rapor havuzuna aktarım doğrulanır.
require 'tmpdir'
require 'json'
require 'fileutils'
require 'rbconfig'

ROOT = File.expand_path('..', __dir__)
RUBY = RbConfig.ruby
FAKE_CLI = File.join(ROOT, 'test', 'fixtures', 'fake_shannon_cli.rb')
WINDOWS = !!(RUBY_PLATFORM =~ /win32|mingw|mswin/)

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

def make_wrapper(dir, name, role)
  if WINDOWS
    path = File.join(dir, "#{name}.cmd")
    content = "@echo off\r\n\"#{RUBY}\" \"#{FAKE_CLI}\" #{role} %*\r\nexit /b %ERRORLEVEL%\r\n"
    File.write(path, content)
    path
  else
    path = File.join(dir, name)
    content = "#!/bin/sh\nexec \"#{RUBY}\" \"#{FAKE_CLI}\" #{role} \"$@\"\n"
    File.write(path, content)
    File.chmod(0o755, path)
    path
  end
end

def wait_until(timeout = 20)
  deadline = Time.now + timeout
  while Time.now < deadline
    value = yield
    return value if value
    sleep 0.15
  end
  nil
end

Dir.mktmpdir do |dir|
  scope_file = File.join(dir, 'scope.json')
  audit_file = File.join(dir, 'audit.jsonl')
  File.write(scope_file, JSON.generate(
    'engagement' => 'shannon-e2e',
    'authorized_at' => Time.now.iso8601,
    'targets' => ['127.0.0.1'],
    'allowed_actions' => %w[scan vuln exploit],
    'operator' => 'tester'
  ))
  ENV['NETANALYZER_SCOPE_FILE'] = scope_file
  ENV['NETANALYZER_AUDIT_FILE'] = audit_file

  bindir = File.join(dir, 'bin')
  Dir.mkdir(bindir)
  old_env = {}
  env = {
    'NETANALYZER_NODE_PATH' => make_wrapper(bindir, 'node', 'node'),
    'NETANALYZER_NPX_PATH' => make_wrapper(bindir, 'npx', 'npx'),
    'NETANALYZER_DOCKER_PATH' => make_wrapper(bindir, 'docker', 'docker'),
    'ANTHROPIC_API_KEY' => 'test-only-not-a-real-key'
  }
  env.each do |k, v|
    old_env[k] = ENV[k]
    ENV[k] = v
  end
  old_sleep = ENV['FAKE_SHANNON_SLEEP']
  ENV.delete('FAKE_SHANNON_SLEEP')

  require_relative '../lib/network_analyzer/executable_finder'
  require_relative '../lib/network_analyzer/shannon_runner'
  NetworkAnalyzer::ExecutableFinder.clear_cache!

  SR = NetworkAnalyzer::ShannonRunner
  repo_dir = File.join(dir, 'repo')
  Dir.mkdir(repo_dir)
  SR.reset_status_cache!

  # ── 1. Durum: tüm gereksinimler sahte ortamda hazır ─────────────────
  st = SR.status(force: true)
  assert('status_runnable', st[:runnable] == true && st[:missing] == [], "missing=#{st[:missing].inspect}")
  assert('status_node_v22', st.dig(:node, :major) == 22 && st.dig(:docker, :daemon_version) == '27.0.0')
  assert('status_credentials_detected', st.dig(:ai_credentials, :visible) == true &&
         st.dig(:ai_credentials, :env_vars).include?('ANTHROPIC_API_KEY'))

  mutex = Mutex.new
  state = { shannon_tasks: {}, tool_results: {} }
  events = []
  audits = []
  broadcast = ->(event, data) { events << [event, data] }
  audit = ->(payload) { audits << payload }

  # ── 2. Başarılı tam çalışma ─────────────────────────────────────────
  res = SR.start(
    { 'url' => 'http://127.0.0.1:3000', 'repo' => repo_dir,
      'authorized' => true, 'consent' => true, 'timeout' => 120, 'workspace' => 'e2e-ws' },
    state: state, mutex: mutex, broadcast: broadcast, audit: audit
  )
  assert('start_ok', res[:ok] || res[:task_id], res.inspect)
  task_id = res[:task_id]
  assert('start_output_dir', res[:output_dir].to_s.start_with?(File.join(ROOT, 'data', 'shannon')))

  finished = wait_until(25) { mutex.synchronize { state.dig(:shannon_tasks, task_id, :status) } == 'completed' }
  assert('task_completed', finished,
         mutex.synchronize { state.dig(:shannon_tasks, task_id, :status) }.to_s)
  task = mutex.synchronize { state[:shannon_tasks][task_id] }
  assert('exit_code_zero', task[:exit_code] == 0, "exit=#{task[:exit_code].inspect}")
  assert('live_output_captured', task[:output].to_s.include?('[shannon] workspace=e2e-ws') &&
         task[:output].to_s.include?('artifacts written'), task[:output].to_s[0, 200])
  assert('findings_parsed', task[:findings].size == 2, "count=#{task[:findings].size}")
  f1 = task[:findings].find { |f| f[:title].include?('SQLI-001') }
  assert('sarif_verified_preserved', f1 && f1[:verified] == true && f1[:severity] == 'critical' &&
         f1[:cve] == 'CVE-2026-1111' && f1[:port] == 3000 && f1[:source] == 'shannon', f1.inspect[0, 250])
  f2 = task[:findings].find { |f| f[:title].include?('XSS-002') }
  assert('sarif_unverified_preserved', f2 && f2[:verified] == false && f2[:severity] == 'medium')
  types = Array(task[:artifacts]).map { |a| a[:type] }
  assert('artifacts_collected', types.include?('sarif') && types.include?('markdown'), "types=#{types.inspect}")
  assert('artifacts_exist', Array(task[:artifacts]).all? { |a| File.file?(a[:path]) })
  entry = mutex.synchronize { state.dig(:tool_results, task_id) }
  assert('tool_results_pooled', entry && entry[:tool] == 'shannon' && entry[:status] == 'completed' &&
         entry.dig(:summary, :findings) == 2 && entry[:findings].size == 2, entry.inspect[0, 200])
  assert('broadcast_events', events.any? { |e, _| e == 'shannon_output' } &&
         events.any? { |e, d| e == 'shannon_complete' && d[:task_id] == task_id })
  assert('audit_called', audits.any? { |a| a[:action] == 'shannon_scan' && a[:task_id] == task_id } &&
         audits.any? { |a| a[:action] == 'shannon_scan_finished' && a[:task_id] == task_id }, audits.inspect)
  FileUtils.rm_rf(res[:output_dir]) if res[:output_dir]

  # ── 3. İptal edilen çalışma: bulgu ve tool_results yazılmamalı ──────
  ENV['FAKE_SHANNON_SLEEP'] = '30'
  state2 = { shannon_tasks: {}, tool_results: {} }
  res2 = SR.start(
    { 'url' => 'http://127.0.0.1:3000', 'repo' => repo_dir,
      'authorized' => true, 'consent' => true, 'timeout' => 120 },
    state: state2, mutex: mutex, broadcast: broadcast, audit: audit
  )
  assert('cancel_start_ok', res2[:task_id], res2.inspect)
  task2 = res2[:task_id]
  started = wait_until(15) { mutex.synchronize { state2.dig(:shannon_tasks, task2, :output).to_s.include?('recon started') } }
  assert('cancel_process_started', started)
  cancel_res = SR.cancel(task2, state: state2, mutex: mutex, broadcast: broadcast)
  assert('cancel_ack', cancel_res[:status] == 'cancelling', cancel_res.inspect)
  cancelled = wait_until(20) { mutex.synchronize { state2.dig(:shannon_tasks, task2, :status) } == 'cancelled' }
  assert('task_cancelled', cancelled, mutex.synchronize { state2.dig(:shannon_tasks, task2, :status) }.to_s)
  task2_state = mutex.synchronize { state2[:shannon_tasks][task2] }
  assert('cancelled_no_findings', Array(task2_state[:findings]).empty?)
  assert('cancelled_not_pooled', mutex.synchronize { (state2[:tool_results] || {}).key?(task2) } == false)
  FileUtils.rm_rf(res2[:output_dir]) if res2[:output_dir]
  ENV['FAKE_SHANNON_SLEEP'] = old_sleep

  # ── 4. Kapsam dışı hedef reddedilmeli ──────────────────────────────
  outside = SR.start(
    { 'url' => 'https://not-in-scope.example.com', 'repo' => repo_dir,
      'authorized' => true, 'consent' => true },
    state: state, mutex: mutex
  )
  assert('outside_scope_rejected', outside[:error] == 'target_out_of_scope' &&
         outside[:target] == 'not-in-scope.example.com', outside.inspect[0, 250])

  # ── 5. Runtime/anahtar eksikse başlatma reddedilmeli ───────────────
  old_provider = {}
  SR::PROVIDER_ENV_KEYS.each do |k|
    old_provider[k] = ENV[k]
    ENV.delete(k)
  end
  SR.reset_status_cache!
  bad = SR.start(
    { 'url' => 'http://127.0.0.1:3000', 'repo' => repo_dir,
      'authorized' => true, 'consent' => true },
    state: state, mutex: mutex
  )
  assert('missing_runtime_rejected', bad[:error] == 'runtime_not_ready' &&
         Array(bad[:detail]).any? { |m| m.include?('AI') }, bad.inspect[0, 300])
  old_provider.each { |k, v| v.nil? ? ENV.delete(k) : ENV[k] = v }

  old_env.each { |k, v| v.nil? ? ENV.delete(k) : ENV[k] = v }
end

puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
