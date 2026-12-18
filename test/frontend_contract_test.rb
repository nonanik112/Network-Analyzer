# test/frontend_contract_test.rb
# Ağ gerektirmeyen arayüz/rapor sözleşme testleri:
# - Sekme ve panel sayısı, yeni Shannon / Nessus import / Kurulum hook'ları
# - Rapor bölüm sayısının 53 olarak korunması
# - Kılavuz/README içerik ve yasal not varlığı
# - CI yapılandırmasının birim test giriş noktasını çalıştırması
require 'rbconfig'
require_relative '../lib/network_analyzer/report_builder'
require_relative '../lib/network_analyzer/section_guide'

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
assert('tab_count_51', tab_count == 51, "count=#{tab_count}")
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

# ── Yeni sekmeler: Bilgi Toplama, Saldırı, 2FA/MFA, DestroyList TI, Ters Proxy, Tatbikat, Kılavuz
new_keys = {
  'recon' => 'p-recon', 'attack' => 'p-attack',
  'mfa' => 'p-mfa', 'destroy' => 'p-destroy', 'proxy' => 'p-proxy',
  'drill' => 'p-drill', 'rehber' => 'p-rehber'
}
new_keys.each do |key, panel|
  assert("new_tab_#{key}", index.include?(%(data-tab="#{key}")))
  assert("new_panel_#{key}", index.include?(%(id="#{panel}")))
end
assert('new_script_tags',
       %w[/js/mfa.js /js/destroy_list.js /js/proxy.js /js/drill.js /js/recon.js /js/attack.js /js/section_guide.js].all? { |js| index.include?(js) })
assert('new_js_files_exist',
       %w[mfa.js destroy_list.js proxy.js drill.js recon.js attack.js section_guide.js].all? { |f| File.file?(File.join(ROOT, 'public/js', f)) })
mfa_js = read_utf8('public/js/mfa.js')
destroy_js = read_utf8('public/js/destroy_list.js')
proxy_js = read_utf8('public/js/proxy.js')
drill_js = read_utf8('public/js/drill.js')
recon_js = read_utf8('public/js/recon.js')
attack_js = read_utf8('public/js/attack.js')
guide_js = read_utf8('public/js/section_guide.js')
assert('mfa_js_hooks', mfa_js.include?('window.loadMfaStatus') && mfa_js.include?('window.loadMfaPlaybook') &&
       mfa_js.include?('window.runMfaAudit') && mfa_js.include?('/api/mfa/audit') &&
       mfa_js.include?('redact'))
assert('mfa_panel_controls',
       %w[mfa-uri mfa-secret mfa-code mfa-consent mfa-authorized mfa-result mfa-status mfa-playbook].all? { |id| index.include?(%(id="#{id}")) })
assert('destroy_js_hooks',
       %w[window.loadDestroyStatus window.destroyCheck window.destroyBulk window.destroyFeed
          window.destroyDelta window.destroyHealth window.destroyStats window.destroyIntel].all? { |h| destroy_js.include?(h) } &&
       destroy_js.include?('untrusted'))
assert('destroy_panel_controls',
       %w[destroy-consent destroy-authorized destroy-domain destroy-format destroy-bulk destroy-search-q
          destroy-feed-list destroy-feed-format destroy-since destroy-result].all? { |id| index.include?(%(id="#{id}")) })
assert('proxy_js_hooks', proxy_js.include?('window.loadProxyStatus') && proxy_js.include?('window.proxyPlan') &&
       proxy_js.include?('window.proxyStart') && proxy_js.include?('window.proxyStop'))
assert('proxy_panel_controls',
       %w[proxy-host proxy-scheme proxy-port proxy-listen-port proxy-engine proxy-consent proxy-authorized
          proxy-status proxy-runtime proxy-result].all? { |id| index.include?(%(id="#{id}")) })
assert('drill_js_hooks', drill_js.include?('window.loadDrillStatus') &&
       drill_js.include?('window.startDrill') && drill_js.include?('window.drillAnswer') &&
       drill_js.include?('window.drillReport') && drill_js.include?('/api/drill/start') &&
       drill_js.include?('/api/drill/answer') && drill_js.include?('/api/drill/report/') &&
       drill_js.include?('sentetik') && drill_js.include?('kanıt havuzuna eklenmez'))
assert('drill_panel_controls',
       %w[drill-scenario drill-target drill-controls drill-consent drill-authorized
          drill-summary drill-authorized-targets drill-next drill-run drill-result drill-runs].all? { |id| index.include?(%(id="#{id}")) })
assert('recon_js_hooks',
       recon_js.include?('window.loadReconStatus') && recon_js.include?('window.loadReconResults') &&
       recon_js.include?('window.runRecon') && recon_js.include?('/api/recon/status') &&
       recon_js.include?('/api/recon/run') && recon_js.include?('consent') && recon_js.include?('authorized'))
assert('recon_panel_controls',
       %w[recon-action recon-target recon-action-info recon-scheme recon-port recon-path recon-timeout
          recon-ports recon-dkim-selectors recon-consent recon-authorized recon-summary recon-authorized-targets
          recon-result recon-results].all? { |id| index.include?(%(id="#{id}")) })
assert('recon_ui_new_fields',
       recon_js.include?('false_positive_note') && recon_js.include?('recon-dkim-selectors') &&
       index.include?('e-posta hijyeni') && index.include?('DKIM'))
assert('attack_js_hooks',
       attack_js.include?('window.loadAttackStatus') && attack_js.include?('window.loadAttackResults') &&
       attack_js.include?('window.runAttack') && attack_js.include?('/api/attack/status') &&
       attack_js.include?('/api/attack/run') && attack_js.include?('consent') && attack_js.include?('authorized'))
assert('attack_panel_controls',
       %w[attack-action attack-target attack-action-info attack-scheme attack-port attack-path attack-timeout
          attack-ports attack-query-params attack-consent attack-authorized attack-summary
          attack-authorized-targets attack-result attack-results].all? { |id| index.include?(%(id="#{id}")) })
assert('attack_ui_new_fields',
       attack_js.include?('false_positive_note') && attack_js.include?('tls_configuration_audit') &&
       index.include?('TLS yap') && index.include?('güven düzeyi'))
assert('guide_js_hooks', guide_js.include?('window.loadSectionGuide') && guide_js.include?('/api/guide/sections') &&
       guide_js.include?('data-guide-tab') && guide_js.include?('window.goTab'))
assert('nav_new_tabs',
       security_js.include?("'recon'") && security_js.include?("'attack'") &&
       security_js.include?("'mfa'") && security_js.include?("'destroy'") &&
       security_js.include?("'proxy'") && security_js.include?("'drill'") && security_js.include?("'rehber'"))
assert('gotab_new_hooks',
       security_js.include?("if (key === 'recon')") && security_js.include?("if (key === 'attack')") &&
       security_js.include?("if (key === 'mfa')") && security_js.include?("if (key === 'destroy')") &&
       security_js.include?("if (key === 'proxy')") && security_js.include?("if (key === 'drill')") &&
       security_js.include?("if (key === 'rehber')"))
guide_keys = NetworkAnalyzer::SectionGuide.all.map { |s| s[:key] }
index_tabs = index.scan(/data-tab="([^"]+)"/).flatten.uniq
assert('guide_keys_match_tabs', guide_keys.sort == index_tabs.sort,
       "missing=#{(guide_keys - index_tabs).inspect} extra=#{(index_tabs - guide_keys).inspect}")
assert('guide_keys_have_panels', guide_keys.all? { |k| index.include?(%(id="p-#{k}")) })
assert('guide_51_entries', NetworkAnalyzer::SectionGuide.all.length == 51 &&
       NetworkAnalyzer::SectionGuide.payload[:count] == 51)
dashboard_src = read_utf8('lib/network_analyzer/dashboard_server.rb')
assert('new_api_routes',
       %w[/api/guide/sections /api/recon/status /api/recon/playbook /api/recon/results /api/recon/run
          /api/attack/status /api/attack/playbook /api/attack/results /api/attack/run
          /api/mfa/status /api/mfa/playbook /api/mfa/audit /api/destroy/status
          /api/destroy/check /api/destroy/bulk /api/destroy/feed /api/destroy/delta
          /api/proxy/status /api/proxy/plan /api/proxy/start /api/proxy/stop
          /api/drill/status /api/drill/runs /api/drill/start /api/drill/answer /api/drill/reset].all? { |r| dashboard_src.include?(r) } &&
       dashboard_src.include?("/api/drill/run/:id") && dashboard_src.include?("/api/drill/report/:id"))
assert('new_routes_consent_gated',
       dashboard_src.include?('def destroy_execute(body') &&
       dashboard_src[/def destroy_execute\(body.*?end/m].to_s.include?('explicit_consent?(body)') &&
       dashboard_src.scan("post '/api/destroy/").length >= 10 &&
       dashboard_src.scan('destroy_execute(body').length >= 10 &&
       dashboard_src[/post '\/api\/mfa\/audit'.*?result\.to_json/m].to_s.include?('explicit_consent?(body)') &&
       dashboard_src[/post '\/api\/drill\/start'.*?explicit_consent\?\(body\)/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/drill\/answer'.*?explicit_consent\?\(body\)/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/drill\/reset'.*?explicit_consent\?\(body\)/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/recon\/run'.*?explicit_consent\?\(body\)/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/attack\/run'.*?explicit_consent\?\(body\)/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/recon\/run'.*?AuthzScope\.authorized\?/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/attack\/run'.*?AuthzScope\.authorized\?/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/recon\/run'.*?AuthzScope\.audit_action/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/attack\/run'.*?AuthzScope\.audit_action/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/recon\/run'.*?EvidenceStore\.recordable_result\?/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/attack\/run'.*?EvidenceStore\.recordable_result\?/m].to_s.length > 10 &&
       dashboard_src.include?('STATE[:recon_results]') && dashboard_src.include?('STATE[:attack_results]') &&
       read_utf8('lib/network_analyzer/reverse_proxy.rb').include?("consent=true ve authorized=true zorunludur"))
assert('recon_attack_not_recorded_in_evidence_store',
       !dashboard_src[/post '\/api\/recon\/run'.*?get '\/api\/state'/m].to_s.include?('record_evidence') &&
       !dashboard_src[/post '\/api\/attack\/run'.*?get '\/api\/state'/m].to_s.include?('record_evidence'))
assert('drill_not_recorded_as_evidence',
       !dashboard_src[/post '\/api\/drill\/start'.*?get '\/api\/state'/m].to_s.include?('record_evidence') &&
       read_utf8('lib/network_analyzer/attack_drill.rb').include?('not_evidence: true') &&
       read_utf8('lib/network_analyzer/attack_drill.rb').include?('synthetic: true') &&
       read_utf8('lib/network_analyzer/attack_drill.rb').include?('simulated: true'))
assert('destroy_finalize_gate',
       dashboard_src.include?('def finalize_destroy_query') && dashboard_src.include?('status == \'completed\''))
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

# ── Rapor entegrasyonu: mfa / destroy / proxy (bölüm sayısı 53 kalır) ─
rb_new = NetworkAnalyzer::ReportBuilder.new({
  authz: { targets: [], actions: [], profiles: [] },
  mfa: [{ issuer: 'Sirket', account: 'own@example.test', algorithm: 'SHA256', digits: 8,
          period: 30, secret_bits: 160, estimated_entropy_bits: 62.4, score: 100, grade: 'A',
          findings: [], code_checked: false, audited_at: '2026-01-01T00:00:00Z' }],
  destroy: [{ target: 'example.com', status: 'completed', threat: true, severity: 'high',
              risk_score: 55, lists: { 'primary' => true }, queried_at: '2026-01-01T00:00:00Z' }],
  tools: { tools: { nginx: { available: false, note: 'kurulu değil' } } },
  proxy: { listen_host: '127.0.0.1', listen_port: 8088, upstream_scheme: 'http',
           upstream_host: '127.0.0.1', upstream_port: 3000, pid: 4321,
           started_at: '2026-01-01T00:00:00Z', open_proxy: false }
})
authz_html = rb_new.send(:s_authz)
threat_html = rb_new.send(:s_threat)
tools_html = rb_new.send(:s_tools)
avail = NetworkAnalyzer::ReportBuilder.availability(
  mfa: [{ status: 'completed' }], destroy: [{ status: 'completed' }],
  authz: { targets: [] }, evidence: {}
)
assert('report_authz_mfa_renders',
       authz_html.include?('2FA / MFA defansif denetimi') && authz_html.include?('Sirket') &&
       authz_html.include?('own@example.test') && authz_html.include?('SHA256') &&
       authz_html.include?('Secret ve doğrulama kodu hiçbir zaman rapora yazılmaz'), authz_html[0, 200])
assert('report_threat_destroy_renders',
       threat_html.include?('DestroyList Threat Intelligence') && threat_html.include?('example.com') &&
       threat_html.include?('EVET') && threat_html.include?('güvenilmeyen veridir'), threat_html[0, 200])
assert('report_tools_proxy_renders',
       tools_html.include?('Aktif yerel ters proxy') && tools_html.include?('127.0.0.1:8088') &&
       tools_html.include?('http://127.0.0.1:3000') && tools_html.include?('4321'),
       tools_html[0, 200])
proxy_only_html = NetworkAnalyzer::ReportBuilder.new(
  { tools: nil,
    proxy: { listen_host: '127.0.0.1', listen_port: 18088, upstream_scheme: 'http',
             upstream_host: '92.45.62.51', upstream_port: 80, pid: 99,
             started_at: '2026-01-01T00:00:00Z', open_proxy: false } }
).send(:s_tools)
assert('report_tools_proxy_only_renders',
       proxy_only_html.include?('Aktif yerel ters proxy') &&
       proxy_only_html.include?('127.0.0.1:18088') && !proxy_only_html.include?('Araç durumu alınamadı'),
       proxy_only_html[0, 120])
assert('report_availability_new', avail['authz'][:count] >= 1 &&
       avail['threat'][:count] >= 1 && avail['authz'][:available] == true, avail['authz'].inspect)
avail_proxy = NetworkAnalyzer::ReportBuilder.availability(
  proxy: { listen_host: '127.0.0.1', listen_port: 8088 }, evidence: {}
)
assert('report_availability_proxy_only',
       avail_proxy['tools'][:count] >= 1 && avail_proxy['tools'][:available] == true,
       avail_proxy['tools'].inspect)
rb_bases = NetworkAnalyzer::ReportBuilder.new({
  recon: [{ action: 'port_discovery', action_name: 'TCP Port Keşfi', target: '92.45.62.51',
            status: 'completed', scanned_ports: 2, open_count: 1, closed_count: 1, filtered_count: 0,
            open_ports: [{ port: 80, service: 'HTTP' }], mitre: ['T1046'],
            recorded_at: '2026-01-01T00:00:00Z' }],
  attack: [{ action: 'http_methods_audit', action_name: 'HTTP Metot İzin Denetimi', target: '92.45.62.51',
             status: 'completed', http_status: 200, allow_methods: %w[GET OPTIONS],
             mitre: ['T1595.002'], recorded_at: '2026-01-01T00:00:00Z' }]
})
deep_html = rb_bases.send(:s_deep)
avail_bases = NetworkAnalyzer::ReportBuilder.availability(
  recon: [{ status: 'completed' }], attack: [{ status: 'completed' }], evidence: {}
)
assert('report_deep_recon_attack_renders',
       deep_html.include?('Bilgi Toplama Tabanı (ReconBase)') &&
       deep_html.include?('Saldırı Tabanı (AttackBase) — Zararsız Doğrulama') &&
       deep_html.include?('TCP Port Keşfi') && deep_html.include?('açık=1/2') &&
       deep_html.include?('HTTP Metot İzin Denetimi') && deep_html.include?('Allow=GET,OPTIONS') &&
       deep_html.include?('hata/ret kayıtları yazılmaz') &&
       deep_html.include?('exploit, brute-force'), deep_html[0, 200])
assert('report_availability_recon_attack',
       avail_bases['deep'][:count] == 2 && avail_bases['deep'][:available] == true,
       avail_bases['deep'].inspect)
assert('report_sections_still_53', NetworkAnalyzer::ReportBuilder::SECTIONS.size == 53)

# ── Kılavuz / README / dokümanlar / CI ───────────────────────────────
assert('guide_51_tabs', guide.include?('(51 Sekme)'))
assert('guide_51_table_rows', guide.scan(/^\| \d+ \| \*\*/).length == 51)
assert('guide_new_sections',
       guide.include?('**Bilgi Toplama Tabanı**') && guide.include?('**Saldırı Tabanı**') &&
       guide.include?('**2FA / MFA**') && guide.include?('**DestroyList TI**') &&
       guide.include?('**Ters Proxy**') && guide.include?('**Saldırı Tatbikatı**') &&
       guide.include?('**Bölüm Kılavuzu**'))
assert('guide_new_api_examples',
       guide.include?('/api/guide/sections') && guide.include?('/api/recon/run') &&
       guide.include?('/api/attack/run') && guide.include?('/api/mfa/audit') &&
       guide.include?('/api/destroy/check') && guide.include?('/api/proxy/plan') &&
       guide.include?('/api/drill/start'))
assert('guide_vault', guide.include?('Kimlik Kasası Şifreleme'))
assert('guide_shannon', guide.include?('Shannon AI Pentester Entegrasyonu'))
assert('guide_nessus_import', guide.include?('.nessus Dosyası İçe Aktarma'))
assert('guide_license_note', guide.include?('lisans korumalarını **kırmaz'))
assert('docs_new_files',
       File.file?(File.join(ROOT, 'docs/destroylist.md')) &&
       File.file?(File.join(ROOT, 'docs/mfa_audit.md')) &&
       File.file?(File.join(ROOT, 'docs/reverse_proxy.md')) &&
       File.file?(File.join(ROOT, 'docs/attack_drill.md')) &&
       File.file?(File.join(ROOT, 'docs/recon_base.md')) &&
       File.file?(File.join(ROOT, 'docs/attack_base.md')) &&
       File.file?(File.join(ROOT, 'docs/roe_template.md')) &&
       File.file?(File.join(ROOT, 'docs/isolated_lab_harness.md')))
assert('sigma_rules_expected_files',
       %w[identity_aitm_session_replay.yml identity_mfa_fatigue.yml identity_helpdesk_mfa_reset.yml
          identity_oauth_consent_grant.yml win_explicit_credential_logon.yml win_sensitive_object_access.yml
          win_failed_logon.yml win_service_install.yml win_user_created.yml linux_auth_failure.yml]
       .all? { |f| File.file?(File.join(ROOT, 'config/sigma_rules', f)) })
assert('docs_destroylist_content',
       read_utf8('docs/destroylist.md').include?('CC0 1.0') &&
       read_utf8('docs/destroylist.md').include?('untrusted') &&
       read_utf8('docs/destroylist.md').include?('/v1/check/bulk'))
assert('docs_mfa_content',
       read_utf8('docs/mfa_audit.md').include?('Yalnızca defansif') &&
       read_utf8('docs/mfa_audit.md').include?('RFC 4226') &&
       read_utf8('docs/mfa_audit.md').include?('/api/mfa/audit'))
assert('docs_reverse_proxy_content',
       read_utf8('docs/reverse_proxy.md').include?('127.0.0.1') &&
       read_utf8('docs/reverse_proxy.md').include?('CONNECT') &&
       read_utf8('docs/reverse_proxy.md').include?('upstream_blocked_metadata'))
assert('docs_attack_drill_content',
       read_utf8('docs/attack_drill.md').include?('sentetik') &&
       read_utf8('docs/attack_drill.md').include?('92.45.62.51') &&
       read_utf8('docs/attack_drill.md').include?('not_evidence') &&
       read_utf8('docs/attack_drill.md').include?('53 bölümlük') &&
       read_utf8('docs/attack_drill.md').include?('/api/drill/start') &&
       read_utf8('docs/attack_drill.md').include?('helpdesk_takeover') &&
       read_utf8('docs/attack_drill.md').include?('oauth_persistence') &&
       read_utf8('docs/attack_drill.md').include?('MITRE ATT&CK') &&
       read_utf8('docs/attack_drill.md').include?('detection_priority'))
assert('docs_recon_base_content',
       read_utf8('docs/recon_base.md').include?('salt-okunur') &&
       read_utf8('docs/recon_base.md').include?('92.45.62.51') &&
       read_utf8('docs/recon_base.md').include?('consent=true') &&
       read_utf8('docs/recon_base.md').include?('AuthzScope') &&
       read_utf8('docs/recon_base.md').include?('53 bölümlük') &&
       read_utf8('docs/recon_base.md').include?('/api/recon/run') &&
       read_utf8('docs/recon_base.md').include?('target_blocked') &&
       read_utf8('docs/recon_base.md').include?('email_hygiene') &&
       read_utf8('docs/recon_base.md').include?('SPF') &&
       read_utf8('docs/recon_base.md').include?('evidence_quality'))
assert('docs_attack_base_content',
       read_utf8('docs/attack_base.md').include?('zararsız') &&
       read_utf8('docs/attack_base.md').include?('92.45.62.51') &&
       read_utf8('docs/attack_base.md').include?('consent=true') &&
       read_utf8('docs/attack_base.md').include?('AuthzScope') &&
       read_utf8('docs/attack_base.md').include?('53 bölümlük') &&
       read_utf8('docs/attack_base.md').include?('/api/attack/run') &&
       read_utf8('docs/attack_base.md').include?('brute-force') &&
       read_utf8('docs/attack_base.md').include?('tls_configuration_audit') &&
       read_utf8('docs/attack_base.md').include?('TLS Yapılandırma Denetimi') &&
       read_utf8('docs/attack_base.md').include?('evidence_quality'))
assert('docs_roe_and_lab_content',
       read_utf8('docs/roe_template.md').include?('TCK 243-244') &&
       read_utf8('docs/roe_template.md').include?('KVKK') &&
       read_utf8('docs/roe_template.md').include?('92.45.62.51') &&
       read_utf8('docs/roe_template.md').include?('yazılı yetki') &&
       read_utf8('docs/isolated_lab_harness.md').include?('izole') &&
       read_utf8('docs/isolated_lab_harness.md').include?('ROE') &&
       read_utf8('docs/isolated_lab_harness.md').include?('AttackDrill') &&
       read_utf8('docs/isolated_lab_harness.md').downcase.include?('harici araçlar'))
assert('docs_siem_sigma_new_rules_note',
       read_utf8('docs/siem_sigma_fim_cis.md').include?('identity_') &&
       read_utf8('docs/siem_sigma_fim_cis.md').include?('4648'))
assert('readme_new_features', readme.include?('Şifreli Kimlik Kasası') &&
       readme.include?('Dosyası İçe Aktarma') &&
       readme.include?('Shannon AI Pentester Entegrasyonu') &&
       readme.include?('Bilgi Toplama Tabanı') && readme.include?('Saldırı Tabanı'))
assert('readme_new_sections_51',
       readme.include?('Tüm 51 sekme') && readme.include?('DestroyList Threat Intelligence') &&
       readme.include?('2FA / MFA Defansif Denetim') && readme.include?('Ters Proxy') &&
       readme.include?('Saldırı Zinciri Tatbikatı') && readme.include?('docs/attack_drill.md') &&
       readme.include?('Bölüm Kılavuzu') && readme.include?('docs/destroylist.md') &&
       readme.include?('Bilgi Toplama Tabanı') && readme.include?('Saldırı Tabanı') &&
       readme.include?('docs/recon_base.md') && readme.include?('docs/attack_base.md'))
assert('readme_osint_email_allowlist', readme.include?('allowlist’teki kendi e-postanız'))
assert('run_unit_tests_osint', read_utf8('test/run_unit_tests.rb').include?('osint_test.rb'))
assert('run_unit_tests_pcap', read_utf8('test/run_unit_tests.rb').include?('pcap_test.rb'))
assert('run_unit_tests_file_analyzer', read_utf8('test/run_unit_tests.rb').include?('file_analyzer_test.rb'))
assert('run_unit_tests_new_modules',
       read_utf8('test/run_unit_tests.rb').include?('recon_base_test.rb') &&
       read_utf8('test/run_unit_tests.rb').include?('attack_base_test.rb') &&
       read_utf8('test/run_unit_tests.rb').include?('destroy_list_test.rb') &&
       read_utf8('test/run_unit_tests.rb').include?('mfa_audit_test.rb') &&
       read_utf8('test/run_unit_tests.rb').include?('reverse_proxy_test.rb') &&
       read_utf8('test/run_unit_tests.rb').include?('attack_drill_test.rb'))
assert('rakefile_new_tasks',
       read_utf8('Rakefile').include?('test_recon_base') &&
       read_utf8('Rakefile').include?('test_attack_base') &&
       read_utf8('Rakefile').include?('test_destroy_list') &&
       read_utf8('Rakefile').include?('test_mfa_audit') &&
       read_utf8('Rakefile').include?('test_reverse_proxy') &&
       read_utf8('Rakefile').include?('test_attack_drill'))
assert('readme_license_note', readme.include?('lisans korumasını kırma'))
assert('ci_matrix', ci.include?('ubuntu-latest') && ci.include?('windows-latest') &&
       ci.include?('macos-latest') && ci.include?('test/run_unit_tests.rb'))
assert('run_unit_tests_self', read_utf8('test/run_unit_tests.rb').include?('frontend_contract_test.rb'))

# ── Sahada hazırlık: preflight paneli, launcher'lar, platform dokümanı ──
installer_js = read_utf8('public/js/installer.js')
assert('preflight_ui_panel',
       index.include?('id="preflight-check"') && index.include?('id="preflight-list"') &&
       index.include?('id="preflight-summary"') && index.include?('Sistem Hazırlık Kontrolü'))
assert('preflight_ui_js',
       installer_js.include?("getJSON('/api/system/preflight')") &&
       installer_js.include?('window.loadSystemPreflight') &&
       installer_js.include?("addEventListener('click'") && installer_js.include?('preflight-check') &&
       installer_js.include?('d.warnings') && installer_js.include?('uyarıları'))
assert('preflight_os_capture_warnings',
       read_utf8('lib/network_analyzer/system_preflight.rb').include?('def capture_warnings') &&
       read_utf8('test/system_preflight_test.rb').include?('warnings_windows_npcap_tshark_pktmon') &&
       read_utf8('test/system_preflight_test.rb').include?('warnings_macos_capture') &&
       read_utf8('test/system_preflight_test.rb').include?('warnings_linux_capture'))
assert('preflight_api_route',
       dashboard_src.include?("get '/api/system/preflight'") &&
       dashboard_src.include?('SystemPreflight.build'))
assert('launchers_exist',
       %w[baslat.bat baslat.sh baslat.command].all? { |f| File.file?(File.join(ROOT, f)) })
bat = read_utf8('baslat.bat')
sh = read_utf8('baslat.sh')
cmd = read_utf8('baslat.command')
assert('launcher_windows',
       bat.include?('where ruby') && bat.include?('bundle check') && bat.include?('bundle install') &&
       bat.include?('bin\\netanalyzer dashboard'), 'bat commands')
assert('launcher_linux',
       sh.include?('command -v ruby') && sh.include?('bundle check') && sh.include?('bundle install') &&
       sh.include?('bin/netanalyzer dashboard') && sh.include?('apt-get install -y ruby-full'), 'sh commands')
assert('launcher_macos',
       cmd.include?('command -v ruby') && cmd.include?('brew install ruby') &&
       cmd.include?('bundle install') && cmd.include?('bin/netanalyzer dashboard'), 'command commands')
assert('platform_setup_doc',
       File.file?(File.join(ROOT, 'docs/platform_setup.md')) &&
       read_utf8('docs/platform_setup.md').include?('/api/system/preflight') &&
       read_utf8('docs/platform_setup.md').include?('baslat.bat') &&
       read_utf8('docs/platform_setup.md').include?('Npcap') &&
       read_utf8('docs/platform_setup.md').include?('yazılı yetki'))
assert('guide_preflight_launchers',
       guide.include?('Sistem Hazırlık Kontrolü') && guide.include?('baslat.bat') &&
       guide.include?('baslat.sh') && guide.include?('baslat.command') &&
       guide.include?('/api/system/preflight') && guide.include?('yazılı izin'))
assert('readme_preflight_launchers',
       readme.include?('baslat.bat') && readme.include?('baslat.sh') && readme.include?('baslat.command') &&
       readme.include?('/api/system/preflight') && readme.include?('docs/platform_setup.md'))
assert('run_unit_tests_preflight', read_utf8('test/run_unit_tests.rb').include?('system_preflight_test.rb'))
assert('rakefile_preflight', read_utf8('Rakefile').include?('test_preflight'))

# CI listesindeki test dosyaları mevcut mu?
run_file = read_utf8('test/run_unit_tests.rb')
listed = run_file.scan(%r{test/[a-z0-9_]+_test\.rb}).uniq
missing = listed.reject { |rel| File.file?(File.join(ROOT, rel)) }
assert('ci_test_files_exist', missing.empty?, "missing=#{missing.inspect}")

puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
