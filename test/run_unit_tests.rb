# test/run_unit_tests.rb
# Tüm harici bağımlılıksız birim testlerini alt süreçlerde çalıştırır.
# Windows/Linux/macOS üzerinde CI için tek giriş noktasıdır.
require 'rbconfig'

root = File.expand_path('..', __dir__)
tests = %w[
  test/tool_installer_test.rb
  test/verified_tool_detection_test.rb
  test/vault_crypto_test.rb
  test/nessus_import_test.rb
  test/shannon_runner_test.rb
  test/shannon_e2e_test.rb
  test/pcap_test.rb
  test/file_analyzer_test.rb
  test/cve_engine_test.rb
  test/malware_ioc_scanner_test.rb
  test/cape_client_test.rb
  test/monitor_score_test.rb
  test/osint_test.rb
  test/recon_base_test.rb
  test/attack_base_test.rb
  test/destroy_list_test.rb
  test/mfa_audit_test.rb
  test/reverse_proxy_test.rb
  test/attack_drill_test.rb
  test/phishing_awareness_test.rb
  test/load_harness_test.rb
  test/stress_legacy_removal_test.rb
  test/flood_reachability_test.rb
  test/flood_emergency_stop_test.rb
  test/auxiliary_authorization_test.rb
  test/passive_mitm_audit_test.rb
  test/prevention_plan_test.rb
  test/system_preflight_test.rb
  test/report_evidence_test.rb
  test/frontend_contract_test.rb
]

failed = []
tests.each do |rel|
  path = File.join(root, rel)
  unless File.file?(path)
    puts "SKIP (bulunamadı) #{rel}"
    next
  end
  puts "\n=== #{rel} ==="
  ok = system(RbConfig.ruby, path)
  failed << rel unless ok
end

puts "\n=== ÖZET ==="
if failed.empty?
  puts "Tüm birim testleri geçti (#{tests.size} dosya)."
  exit 0
else
  puts "Başarısız: #{failed.join(', ')}"
  exit 1
end
