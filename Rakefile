# Rakefile

require 'rake'
require 'rspec/core/rake_task'

RSpec::Core::RakeTask.new(:spec)

task default: :spec

desc "Build portable packages"
task :build_portable do
  puts "Building portable packages..."
  # Linux
  system("bundle install --standalone --path vendor/bundle")
  system("tar czf dist/netanalyzer-linux-x64.tar.gz bin/ lib/ vendor/")
  
  # macOS (cross-compile gerekebilir)
  puts "macOS build requires Xcode tools"
  
  # Windows (Traveling Ruby)
  puts "Windows build requires Traveling Ruby"
end

desc "Install locally"
task :install do
  system("gem build network_analyzer.gemspec")
  system("gem install network_analyzer-*.gem")
end

desc "Run tests"
task :test do
  system("rspec spec/")
end

desc "Run tool installer and executable finder tests"
task :test_tools do
  ruby "test/tool_installer_test.rb"
end

desc "Run credential vault encryption tests"
task :test_vault do
  ruby "test/vault_crypto_test.rb"
end

desc "Run .nessus import tests"
task :test_nessus_import do
  ruby "test/nessus_import_test.rb"
end

desc "Run Shannon AI integration gate tests"
task :test_shannon do
  ruby "test/shannon_runner_test.rb"
end

desc "Run Shannon end-to-end lifecycle test with fake CLI"
task :test_shannon_e2e do
  ruby "test/shannon_e2e_test.rb"
end

desc "Run OSINT / OsintHunter offline unit tests"
task :test_osint do
  ruby "test/osint_test.rb"
end

desc "Run offline PCAP parser tests"
task :test_pcap do
  ruby "test/pcap_test.rb"
end

desc "Run offline file analyzer tests"
task :test_file_analyzer do
  ruby "test/file_analyzer_test.rb"
end

desc "Run passive CVE engine tests (SQLite/JSON fallback)"
task :test_cve_engine do
  ruby "test/cve_engine_test.rb"
end

desc "Run malware/IOC static analysis and reputation tests"
task :test_malware_ioc do
  ruby "test/malware_ioc_scanner_test.rb"
end

desc "Run CAPEv2 dynamic analysis client tests (loopback stub)"
task :test_cape do
  ruby "test/cape_client_test.rb"
end

desc "Run Monitor Security Score weight policy tests"
task :test_monitor_score do
  ruby "test/monitor_score_test.rb"
end

desc "Run ReconBase read-only discovery base tests"
task :test_recon_base do
  ruby "test/recon_base_test.rb"
end

desc "Run AttackBase harmless verification base tests"
task :test_attack_base do
  ruby "test/attack_base_test.rb"
end

desc "Run DestroyList Threat Intelligence client tests (loopback stub)"
task :test_destroy_list do
  ruby "test/destroy_list_test.rb"
end

desc "Run 2FA/MFA defensive audit tests"
task :test_mfa_audit do
  ruby "test/mfa_audit_test.rb"
end

desc "Run reverse proxy policy and local lifecycle tests"
task :test_reverse_proxy do
  ruby "test/reverse_proxy_test.rb"
end

desc "Run synthetic attack chain drill tests"
task :test_attack_drill do
  ruby "test/attack_drill_test.rb"
end

desc "Run awareness-only phishing simulation tests"
task :test_phishing_awareness do
  ruby "test/phishing_awareness_test.rb"
end

desc "Run controlled load harness tests"
task :test_load_harness do
  ruby "test/load_harness_test.rb"
end

desc "Run legacy stress removal and RAMP zero-request safety tests"
task :test_stress_legacy do
  ruby "test/stress_legacy_removal_test.rb"
end

desc "Run passive MITM audit tests"
task :test_passive_mitm_audit do
  ruby "test/passive_mitm_audit_test.rb"
end

desc "Run prevention plan tests"
task :test_prevention_plan do
  ruby "test/prevention_plan_test.rb"
end

desc "Run system preflight (readiness) tests"
task :test_preflight do
  ruby "test/system_preflight_test.rb"
end

desc "Run frontend/report contract tests"
task :test_frontend do
  ruby "test/frontend_contract_test.rb"
end

desc "Run all offline unit tests (CI entry point)"
task :test_units do
  ruby "test/run_unit_tests.rb"
end