# test/fixtures/fake_shannon_cli.rb
# Shannon entegrasyon testleri için sahte CLI. Gerçek Shannon değildir;
# yalnızca süreç yaşam döngüsünü, çıktı akışını ve SARIF artefaktını taklit eder.
require 'json'
require 'fileutils'

role = ARGV.shift.to_s
case role
when 'node'
  if ARGV.include?('--version')
    puts 'v22.0.0'
    exit 0
  end
  puts 'fake-node'
  exit 0
when 'docker'
  if ARGV[0] == '--version'
    puts 'Docker version 27.0.0, build fake'
  elsif ARGV[0] == 'version'
    puts '27.0.0'
  else
    puts 'fake-docker'
  end
  exit 0
when 'npx'
  outdir = ARGV[ARGV.index('-o') + 1] if ARGV.include?('-o')
  workspace = ARGV[ARGV.index('-w') + 1] if ARGV.include?('-w')
  abort 'missing -o' if outdir.to_s.empty?
  abort 'missing -w' if workspace.to_s.empty?

  $stdout.sync = true
  $stderr.sync = true
  puts "[shannon] workspace=#{workspace} out=#{outdir}"
  puts '[shannon] recon started'

  if ENV['FAKE_SHANNON_SLEEP'].to_s.to_f > 0
    sleep ENV['FAKE_SHANNON_SLEEP'].to_f
  end

  FileUtils.mkdir_p(outdir)
  sarif = {
    'version' => '2.1.0',
    'runs' => [{
      'tool' => { 'driver' => { 'name' => 'Shannon Fake CLI' } },
      'results' => [
        {
          'ruleId' => 'SQLI-001',
          'level' => 'error',
          'message' => { 'text' => 'SQL injection confirmed (CVE-2026-1111)' },
          'locations' => [{ 'physicalLocation' => {
            'artifactLocation' => { 'uri' => 'http://127.0.0.1:3000/login' },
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
  }
  File.write(File.join(outdir, 'shannon_report.sarif'), JSON.pretty_generate(sarif))
  File.write(File.join(outdir, 'Shannon_Report.md'),
             "# Shannon Raporu\n\n- SQLI-001: SQL injection confirmed\n- XSS-002: Reflected XSS hypothesis\n")
  puts '[shannon] exploitation finished; artifacts written'
  exit 0
else
  warn "unknown role: #{role}"
  exit 2
end
