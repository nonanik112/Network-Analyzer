# test/frontend_contract_test.rb
# Ağ gerektirmeyen arayüz/rapor sözleşme testleri:
# - Sekme ve panel sayısı, yeni Shannon / Nessus import / Kurulum hook'ları
# - Rapor bölüm sayısının 53 olarak korunması
# - Kılavuz/README içerik ve yasal not varlığı
# - CI yapılandırmasının birim test giriş noktasını çalıştırması
require 'rbconfig'
require_relative '../lib/network_analyzer/report_builder'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

ROOT = File.expand_path('..', __dir__)

def read_utf8(rel)
  path = File.join(ROOT, rel)
  return '' unless File.file?(path)
  File.read(path, encoding: 'UTF-8')
end

index = read_utf8('views/index.erb')
shannon_js = read_utf8('public/js/shannon.js')
nessus_js = read_utf8('public/js/nessus_import.js')
installer_js = read_utf8('public/js/installer.js')
security_js = read_utf8('public/js/security_tools.js')
guide = read_utf8('KULLANIM_KILAVUZU.md')
readme = read_utf8('README.md')
ci = read_utf8('.github/workflows/ci.yml')

# ── Sekmeler / paneller ──────────────────────────────────────────────
tab_count = index.scan(/class="tab(?:\s+on)?"\s+data-tab="/).length
assert('tab_count_44', tab_count == 44, "count=#{tab_count}")
assert('shannon_tab', index.include?('data-tab="shannon"'))
assert('shannon_page', index.include?('id="p-shannon"'))
assert('nessus_import_panel', index.include?('id="nessus-import-file"') &&
       index.include?('id="nessus-import-text"') && index.include?('id="nessus-import-btn"'))
assert('installer_controls', %w[installer-search installer-refresh installer-only-missing installer-only-installed installer-list].all? { |id| index.include?("id=\"#{id}\"") })
assert('script_tags', index.include?('/js/shannon.js') && index.include?('/js/nessus_import.js') && index.include?('/js/installer.js'))
assert('shannon_nav_group', security_js.include?("'shannon'"))
assert('shannon_js_file', File.file?(File.join(ROOT, 'public/js/shannon.js')))
assert('nessus_js_file', File.file?(File.join(ROOT, 'public/js/nessus_import.js')))
assert('shannon_js_hooks', shannon_js.include?('window.startShannon') &&
       shannon_js.include?('window.stopShannon') && shannon_js.include?('window.loadShannonStatus'))
assert('nessus_js_hooks', nessus_js.include?('window.importNessusFile') &&
       nessus_js.include?('window.loadNessusImports'))
assert('installer_js_hooks', installer_js.include?('installer-copy') && installer_js.include?('copyText'))
assert('osint_ui_exposure_authorized', index.include?("consent:consent, authorized:consent"))
assert('osint_ui_posture_authorized', index.include?("authorized: !!(consentEl && consentEl.checked)"))
dashboard_src = read_utf8('lib/network_analyzer/dashboard_server.rb')
assert('osint_client_view_not_evidence', !dashboard_src.include?("request.path == '/api/osint/client-view'"))
assert('evidence_source_from_path', dashboard_src.include?("source: request.path.delete_prefix('/api/')"))
assert('detection_ingest_propagates_status',
       dashboard_src.include?('{ status: result[:status] || matched[:status], sigma: matched, ingest: result }'))

# ── Rapor bölümleri 53 ───────────────────────────────────────────────
sections = NetworkAnalyzer::ReportBuilder::SECTIONS
assert('report_sections_53', sections.size == 53, "count=#{sections.size}")
assert('report_core_sections', %w[summary methodology findings tool_runs nessus authz].all? { |k| sections.key?(k) })
assert('report_has_no_shannon_section', !sections.key?('shannon'))

# ── Kılavuz / README / CI ────────────────────────────────────────────
assert('guide_44_tabs', guide.include?('(44 Sekme)'))
assert('guide_vault', guide.include?('Kimlik Kasası Şifreleme'))
assert('guide_shannon', guide.include?('Shannon AI Pentester Entegrasyonu'))
assert('guide_nessus_import', guide.include?('.nessus Dosyası İçe Aktarma'))
assert('guide_license_note', guide.include?('lisans korumalarını **kırmaz'))
assert('readme_new_features', readme.include?('Şifreli Kimlik Kasası') &&
       readme.include?('Dosyası İçe Aktarma') &&
       readme.include?('Shannon AI Pentester Entegrasyonu'))
assert('readme_osint_email_allowlist', readme.include?('allowlist’teki kendi e-postanız'))
assert('run_unit_tests_osint', read_utf8('test/run_unit_tests.rb').include?('osint_test.rb'))
assert('run_unit_tests_pcap', read_utf8('test/run_unit_tests.rb').include?('pcap_test.rb'))
assert('run_unit_tests_file_analyzer', read_utf8('test/run_unit_tests.rb').include?('file_analyzer_test.rb'))
assert('readme_license_note', readme.include?('lisans korumasını kırma'))
assert('ci_matrix', ci.include?('ubuntu-latest') && ci.include?('windows-latest') &&
       ci.include?('macos-latest') && ci.include?('test/run_unit_tests.rb'))
assert('run_unit_tests_self', read_utf8('test/run_unit_tests.rb').include?('frontend_contract_test.rb'))

# CI listesindeki test dosyaları mevcut mu?
run_file = read_utf8('test/run_unit_tests.rb')
listed = run_file.scan(%r{test/[a-z0-9_]+_test\.rb}).uniq
missing = listed.reject { |rel| File.file?(File.join(ROOT, rel)) }
assert('ci_test_files_exist', missing.empty?, "missing=#{missing.inspect}")

puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
