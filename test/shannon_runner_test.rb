# test/shannon_runner_test.rb
# Shannon entegrasyonu: kapsam/onay kapıları, argv, SARIF ayrıştırma testleri.
# Gerçek Shannon süreci başlatılmaz.
require 'tmpdir'
require 'json'

Dir.mktmpdir do |dir|
  scope_file = File.join(dir, 'scope.json')
  audit_file = File.join(dir, 'audit.jsonl')
  File.write(scope_file, JSON.generate(
    'engagement' => 'test', 'authorized_at' => Time.now.iso8601,
    'targets' => ['127.0.0.1', 'staging.example.test'],
    'allowed_actions' => %w[scan vuln exploit], 'operator' => 'tester'
  ))
  ENV['NETANALYZER_SCOPE_FILE'] = scope_file
  ENV['NETANALYZER_AUDIT_FILE'] = audit_file
  require_relative '../lib/network_analyzer/shannon_runner'

  SR = NetworkAnalyzer::ShannonRunner
  $fails = 0
  assert = lambda do |name, cond, detail = ''|
    ok = !!cond
    puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
    $fails += 1 unless ok
  end

  repo = File.join(dir, 'app-repo')
  Dir.mkdir(repo)
  base = { 'url' => 'http://127.0.0.1:3000', 'repo' => repo, 'authorized' => true, 'consent' => true }

  v = SR.validate_request(base)
  assert.call('valid_request', v[:ok] == true && v[:target] == '127.0.0.1' && v[:repo] == File.expand_path(repo), v.inspect)

  r = SR.validate_request(base.merge('consent' => false))
  assert.call('consent_required', r[:ok] == false && r[:error] == 'consent_required', r.inspect)

  r = SR.validate_request(base.merge('authorized' => 'false'))
  assert.call('authorized_required', r[:ok] == false && r[:error] == 'consent_required', r.inspect)

  r = SR.validate_request(base.merge('url' => 'ftp://127.0.0.1/x'))
  assert.call('invalid_url', r[:ok] == false && r[:error] == 'invalid_url', r.inspect)

  r = SR.validate_request(base.merge('url' => ''))
  assert.call('url_required', r[:ok] == false && r[:error] == 'url_required', r.inspect)

  r = SR.validate_request(base.merge('repo' => ''))
  assert.call('repo_required', r[:ok] == false && r[:error] == 'repo_required', r.inspect)

  r = SR.validate_request(base.merge('repo' => File.join(dir, 'does-not-exist')))
  assert.call('repo_missing', r[:ok] == false && r[:error] == 'repo_not_found', r.inspect)

  r = SR.validate_request(base.merge('url' => 'https://not-in-scope.example.com'))
  assert.call('scope_enforced', r[:ok] == false && r[:error] == 'target_out_of_scope', r.inspect)

  r = SR.validate_request(base.merge('timeout' => 5))
  assert.call('timeout_clamped_min', r[:ok] == true && r[:timeout] == 60, "timeout=#{r[:timeout]}")
  r = SR.validate_request(base.merge('timeout' => 999_999))
  assert.call('timeout_clamped_max', r[:ok] == true && r[:timeout] == 14_400, "timeout=#{r[:timeout]}")

  argv = SR.build_argv(['npx'], url: 'http://127.0.0.1:3000', repo: repo, outdir: File.join(dir, 'out'), workspace: 'ws1')
  assert.call('argv_shape', argv[0] == 'npx' && argv.include?('--yes') && argv.include?('@keygraph/shannon@latest') &&
             argv.include?('start') && argv.include?('-u') && argv.include?('--follow') &&
             argv[argv.index('-w') + 1] == 'ws1', argv.inspect)
  argv2 = SR.build_argv(['node', 'npx-cli.js'], url: 'http://x', repo: repo, outdir: '/tmp/o', workspace: 'w')
  assert.call('argv_node_cli', argv2[0, 2] == ['node', 'npx-cli.js'], argv2.inspect)

  # SARIF ayrıştırma
  sarif_path = File.join(dir, 'report.sarif')
  File.write(sarif_path, JSON.generate(
    'version' => '2.1.0',
    'runs' => [{
      'tool' => { 'driver' => { 'name' => 'Shannon' } },
      'results' => [
        {
          'ruleId' => 'SQLI-001',
          'level' => 'error',
          'message' => { 'text' => 'SQL injection confirmed (CVE-2026-1111)' },
          'locations' => [{ 'physicalLocation' => {
            'artifactLocation' => { 'uri' => 'https://127.0.0.1:3000/login' },
            'region' => { 'startLine' => 42 }
          } }],
          'properties' => { 'severity' => 'critical', 'status' => 'exploited', 'port' => 3000 }
        },
        {
          'ruleId' => 'XSS-002',
          'level' => 'warning',
          'message' => { 'text' => 'Reflected XSS hypothesis' },
          'properties' => { 'status' => 'candidate' }
        }
      ]
    }]
  ))
  findings = SR.parse_sarif(sarif_path, '127.0.0.1')
  assert.call('sarif_count', findings.size == 2, "count=#{findings.size}")
  f1 = findings.first
  assert.call('sarif_fields', f1[:severity] == 'critical' && f1[:verified] == true && f1[:cve] == 'CVE-2026-1111' &&
             f1[:port] == 3000 && f1[:source] == 'shannon' && f1[:target] == '127.0.0.1' &&
             f1[:evidence][:sarif_rule_id] == 'SQLI-001', f1.inspect[0, 300])
  f2 = findings[1]
  assert.call('sarif_unverified', f2[:severity] == 'medium' && f2[:verified] == false &&
             f2[:target] == '127.0.0.1', f2.inspect[0, 200])
  assert.call('sarif_missing', SR.parse_sarif(File.join(dir, 'nope.sarif'), '127.0.0.1') == [])
  bad = File.join(dir, 'bad.sarif')
  File.write(bad, '{not json')
  assert.call('sarif_bad_json', SR.parse_sarif(bad, '127.0.0.1') == [])

  # Durum yapısı: asla sahte 'runnable' iddiası yok
  st = SR.status(force: true)
  assert.call('status_shape', st.is_a?(Hash) && st[:tool] == 'shannon' && st[:simulated] == false &&
             st[:requires_consent] == true && st[:license] == 'AGPL-3.0' &&
             st.key?(:node) && st.key?(:docker) && st.key?(:ai_credentials) && st[:missing].is_a?(Array),
             "runnable=#{st[:runnable]} missing=#{st[:missing].inspect}")
  assert.call('status_runnable_consistent', st[:runnable] == (st[:missing].empty?), "runnable=#{st[:runnable]}")

  # Başlatma kapısı: onay olmadan runtime kontrolüne bile gelmeden reddedilir
  res = SR.start({ 'url' => 'http://127.0.0.1:3000', 'repo' => repo },
                 state: {}, mutex: Mutex.new)
  assert.call('start_consent_gate', res[:error] == 'consent_required', res.inspect)

  puts "FAILS=#{$fails}"
  exit($fails.zero? ? 0 : 1)
end
