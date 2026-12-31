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
app_js = read_utf8('public/js/app.js')
pentest_js = read_utf8('public/js/pentest.js')
file_js = read_utf8('public/js/file_analysis.js')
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
assert('terminal_single_owner',
       app_js.include?('/terminal') && app_js.include?('window.connectTerminal') &&
       app_js.include?('initTerminalInput') &&
       !pentest_js.include?('/terminal') && !pentest_js.include?('initTerminal') &&
       !pentest_js.include?('termWS'))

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
assert('attack_recon_tab_autoload',
       attack_js.include?('[data-tab="attack"]') && attack_js.include?("tab.addEventListener('click'") &&
       attack_js.include?('setTimeout(function () { window.loadAttackStatus') &&
       recon_js.include?('[data-tab="recon"]') && recon_js.include?("tab.addEventListener('click'") &&
       recon_js.include?('setTimeout(function () { window.loadReconStatus'))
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
assert('flood_reachability_uses_test_protocol',
       dashboard_src.include?("require_relative 'flood_reachability'") &&
       dashboard_src.include?('baseline = flood_reachability(target, remote_ip, type, port') &&
       dashboard_src.include?('after = flood_reachability(target, remote_ip, type, port') &&
       !dashboard_src.include?('dns_domain: dns_domain.to_s.strip') &&
       dashboard_src.include?("dns_domain = flood_type == 'dns_flood' ? body['dns_domain'].to_s.strip : nil"))
assert('flood_dns_domain_not_hardcoded',
       !index.include?('id="flood-dns-domain" placeholder="example.com" value="example.com"') &&
       index.include?('id="flood-dns-domain" placeholder="ornek.com"') &&
       app_js.include?("if(type==='dns_flood') {") &&
       app_js.include?('payload.dns_domain='))
assert('aux_and_flood_consent_checkboxes',
       %w[aux-consent aux-authorized flood-consent flood-authorized].all? do |id|
         index.include?(%(id="#{id}"))
       end)
assert('aux_and_flood_consent_payloads',
       app_js.include?("const consent = !!$('aux-consent')?.checked") &&
       app_js.include?("const authorized = !!$('aux-authorized')?.checked") &&
       app_js.include?("body:{target,consent,authorized,options:{scan_type:module,...opts}}") &&
       app_js.include?("const consent   = !!$('flood-consent')?.checked") &&
       app_js.include?("const authorized = !!$('flood-authorized')?.checked") &&
       app_js.include?('const payload={target,type,duration,intensity,port,consent,authorized};'))
msf_route_src = dashboard_src[/post '\/api\/msf'.*?\n    end/m].to_s
legacy_aux_route_src = dashboard_src[/post '\/api\/metasploit\/auxiliary'.*?\n    end/m].to_s
flood_route_src = dashboard_src[/post '\/api\/flood\/start'.*?\n    end/m].to_s
assert('aux_and_flood_routes_consent_gated',
       [msf_route_src, legacy_aux_route_src, flood_route_src].all? do |src|
         src.include?('explicit_consent?(body)') &&
           src.include?('AuthzScope.authorized?') &&
           src.include?('consent_required') &&
           src.include?('target_out_of_scope') &&
           src.include?('audit_action')
       end &&
       !msf_route_src.empty? && msf_route_src.index('explicit_consent?(body)') < msf_route_src.index('Thread.new') &&
       !legacy_aux_route_src.empty? && legacy_aux_route_src.index('explicit_consent?(body)') < legacy_aux_route_src.index('Thread.new') &&
       !flood_route_src.empty? && flood_route_src.index('explicit_consent?(body)') < flood_route_src.index('job_id = SecureRandom.hex'))
assert('aux_syn_flood_defense_in_depth',
       dashboard_src.include?('def self.auxiliary_authorization') &&
       dashboard_src[/def self\.run_auxiliary.*?\n    end/m].to_s.include?('auxiliary_authorization') &&
       dashboard_src[/def self\.syn_flood.*?\n    end/m].to_s.include?('auxiliary_authorization') &&
       dashboard_src[/def self\.syn_flood.*?\n    end/m].to_s.include?("consent.nil? && authorized.nil?"))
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

# ── Savunma modülleri: phishing / yük testi / pasif MITM / önleme planı ──
defense_js = read_utf8('public/js/defense_suite.js')
assert('defense_panels',
       %w[defense-findings-panel defense-phishing-panel defense-mitm-panel
          defense-compliance-actions defense-load-panel defense-flood-load-panel
          defense-global-emergency-stop].all? { |id| index.include?("id=\"#{id}\"") })
assert('defense_phishing_controls',
       %w[phishing-template phishing-recipients phishing-base-url phishing-consent
          phishing-authorized phishing-create-btn phishing-send-btn phishing-cancel-btn
          phishing-campaign-id phishing-status phishing-campaigns phishing-result].all? { |id| index.include?("id=\"#{id}\"") })
assert('defense_load_controls',
       %w[load-url load-stages load-stage-duration load-metrics-url load-consent load-authorized
          load-preflight-btn load-start-btn load-stop-btn load-emergency-btn load-status
          load-chart load-summary load-result].all? { |id| index.include?("id=\"#{id}\"") })
assert('defense_mitm_controls',
       %w[mitm-target mitm-endpoints mitm-interval mitm-consent mitm-authorized
          mitm-audit-btn mitm-start-btn mitm-stop-btn mitm-status mitm-audits mitm-result].all? { |id| index.include?("id=\"#{id}\"") })
assert('defense_prevention_controls',
       %w[prevention-refresh-btn prevention-summary prevention-table prevention-raw
          compliance-action-refresh-btn compliance-action-table].all? { |id| index.include?("id=\"#{id}\"") })
assert('defense_script_and_file',
       index.include?('/js/defense_suite.js') && File.file?(File.join(ROOT, 'public/js/defense_suite.js')))
assert('defense_js_hooks',
       %w[window.loadPreventionPlan window.loadPhishingStatus window.loadPhishingCampaigns
          window.createPhishingCampaign window.sendPhishingCampaign window.cancelPhishingCampaign
          window.loadLoadHarnessStatus window.loadHarnessPreflight window.startLoadHarness
          window.stopLoadHarness window.loadHarnessEmergencyStop window.loadMitmStatus
          window.loadMitmAudits window.runMitmAudit window.startMitmMonitor window.stopMitmMonitor]
         .all? { |h| defense_js.include?(h) })
assert('defense_js_endpoints',
       %w[/api/prevention/plan /api/phishing/campaigns /api/phishing/status
          /api/loadtest/status /api/loadtest/preflight /api/loadtest/start /api/loadtest/runs
          /api/loadtest/emergency-stop /api/mitm/audits /api/mitm/status /api/mitm/audit
          /api/mitm/monitor/start /api/mitm/monitor/stop].all? { |r| defense_js.include?(r) })
assert('defense_security_js_hooks',
       security_js.include?("key === 'compliance'") && security_js.include?("key === 'findings'") &&
       security_js.include?("key === 'stress'") && security_js.include?("key === 'flood'") &&
       security_js.include?('loadPhishingStatus') && security_js.include?('loadMitmStatus') &&
       security_js.include?('loadPreventionPlan') && security_js.include?('loadLoadHarnessStatus'))
assert('defense_api_routes',
       %w[/api/phishing/status /api/phishing/templates /api/phishing/campaigns
          /phishing/education/:token /api/loadtest/status /api/loadtest/runs
          /api/loadtest/preflight /api/loadtest/start /api/loadtest/run/:id
          /api/loadtest/stop/:id /api/loadtest/emergency-stop /api/mitm/status
          /api/mitm/audits /api/mitm/monitor/status /api/mitm/audit
          /api/mitm/monitor/start /api/mitm/monitor/stop /api/prevention/plan]
         .all? { |r| dashboard_src.include?(r) })
assert('defense_routes_gated',
       dashboard_src[/post '\/api\/phishing\/campaigns'.*?explicit_consent\?\(body\)/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/phishing\/campaigns\/:id\/send'.*?explicit_consent\?\(body\)/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/loadtest\/preflight'.*?explicit_consent\?\(body\)/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/loadtest\/start'.*?AuthzScope\.authorized\?/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/loadtest\/start'.*?EvidenceStore\.recordable_result\?/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/mitm\/audit'.*?explicit_consent\?\(body\)/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/mitm\/monitor\/start'.*?AuthzScope\.authorized\?/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/mitm\/audit'.*?EvidenceStore\.recordable_result\?/m].to_s.length > 10 &&
       dashboard_src.include?('STATE[:load_harness_runs]') && dashboard_src.include?('STATE[:mitm_audits]'))
assert('defense_emergency_stop_priority',
       dashboard_src[/post '\/api\/loadtest\/emergency-stop'.*?LoadHarness\.emergency_stop/m].to_s.length > 10 &&
       defense_js.include?('/api/loadtest/emergency-stop'))
assert('defense_phishing_no_credential_collection',
       read_utf8('lib/network_analyzer/phishing_awareness.rb').include?('no_credentials_collected: true') &&
       read_utf8('lib/network_analyzer/phishing_awareness.rb').include?('Bu bir güvenlik tatbikatıydı') &&
       !read_utf8('lib/network_analyzer/phishing_awareness.rb').include?('<form'))
assert('defense_load_harness_safety',
       read_utf8('lib/network_analyzer/load_harness.rb').include?('sınırsız DDoS değildir') &&
       read_utf8('lib/network_analyzer/load_harness.rb').include?('MAX_CONCURRENCY = 200') &&
       read_utf8('lib/network_analyzer/load_harness.rb').include?('MAX_RPS = 500') &&
       read_utf8('lib/network_analyzer/load_harness.rb').include?('protection_detected'))
assert('defense_mitm_passive_only',
       read_utf8('lib/network_analyzer/passive_mitm_audit.rb').include?('passive_only: true') &&
       (read_utf8('lib/network_analyzer/passive_mitm_audit.rb').include?('no_traffic_modification') ||
        read_utf8('lib/network_analyzer/passive_mitm_audit.rb').include?('Trafik değiştirilmez')))
assert('defense_config_files',
       %w[config/load_test_allowlist.json config/metrics_allowlist.json
          config/phishing_allowlist.json config/mitm_expectations.json].all? { |f| File.file?(File.join(ROOT, f)) } &&
       read_utf8('config/authorized_scope.json').include?('"phishing"') &&
       read_utf8('config/authorized_scope.json').include?('"loadtest"') &&
       read_utf8('config/authorized_scope.json').include?('"mitm"'))
assert('authz_local_machine_actions',
       read_utf8('lib/network_analyzer/authz_scope.rb').include?('LOCAL_MACHINE_ACTIONS') &&
       read_utf8('lib/network_analyzer/authz_scope.rb').include?('%w[compliance mitm loadtest]') &&
       read_utf8('lib/network_analyzer/authz_scope.rb').include?('local_machine_target?'))
assert('guide_defense_sections',
       guide.include?('Farkındalık Amaçlı Phishing Tatbikatı') &&
       guide.include?('Kontrollü Yük Testi') &&
       guide.include?('Pasif MITM Tespiti') &&
       guide.include?('Konsolide Önleme Planı') &&
       guide.include?('docs/phishing_awareness.md') && guide.include?('docs/load_harness.md') &&
       guide.include?('docs/mitm_audit.md') && guide.include?('docs/prevention_plan.md'))
assert('guide_defense_api_examples',
       %w[/api/phishing/status /api/phishing/campaigns /api/loadtest/status /api/loadtest/start
          /api/loadtest/emergency-stop /api/mitm/audit /api/mitm/monitor/start
          /api/prevention/plan].all? { |r| guide.include?(r) })
assert('readme_defense_features',
       readme.include?('Farkındalık Amaçlı Phishing Tatbikatı') &&
       readme.include?('Kontrollü Yük Testi') && readme.include?('Pasif MITM Tespiti') &&
       readme.include?('Konsolide Önleme Planı') &&
       readme.include?('docs/phishing_awareness.md') && readme.include?('docs/load_harness.md') &&
       readme.include?('docs/mitm_audit.md') && readme.include?('docs/prevention_plan.md'))
assert('docs_defense_files',
       %w[docs/phishing_awareness.md docs/load_harness.md docs/mitm_audit.md docs/prevention_plan.md]
         .all? { |f| File.file?(File.join(ROOT, f)) })
assert('docs_phishing_content',
       (read_utf8('docs/phishing_awareness.md').include?('no_credentials_collected') ||
        read_utf8('docs/phishing_awareness.md').include?('form')) &&
       read_utf8('docs/phishing_awareness.md').include?('departman') &&
       read_utf8('docs/phishing_awareness.md').include?('/phishing/education/:token') &&
       read_utf8('docs/phishing_awareness.md').include?('consent=true') &&
       read_utf8('docs/phishing_awareness.md').include?('KVKK') &&
       read_utf8('docs/phishing_awareness.md').include?('TCK 243-244'))
assert('docs_load_harness_content',
       read_utf8('docs/load_harness.md').downcase.include?('sınırsız ddos') &&
       read_utf8('docs/load_harness.md').include?('MAX_CONCURRENCY=200') &&
       read_utf8('docs/load_harness.md').include?('/api/loadtest/start') &&
       read_utf8('docs/load_harness.md').include?('/api/loadtest/emergency-stop') &&
       read_utf8('docs/load_harness.md').include?('node_exporter') &&
       read_utf8('docs/load_harness.md').include?('WAF, CAPTCHA') &&
       read_utf8('docs/load_harness.md').include?('consent=true'))
assert('docs_mitm_content',
       read_utf8('docs/mitm_audit.md').include?('pasif') &&
       read_utf8('docs/mitm_audit.md').include?('ARP') &&
       read_utf8('docs/mitm_audit.md').include?('HSTS') &&
       read_utf8('docs/mitm_audit.md').include?('Trafiği değiştirmez') &&
       read_utf8('docs/mitm_audit.md').include?('/api/mitm/audit') &&
       read_utf8('docs/mitm_audit.md').include?('consent=true'))
assert('docs_prevention_content',
       read_utf8('docs/prevention_plan.md').include?('48 saat') &&
       read_utf8('docs/prevention_plan.md').include?('72 saat') &&
       read_utf8('docs/prevention_plan.md').include?('owner') &&
       read_utf8('docs/prevention_plan.md').include?('due_date') &&
       read_utf8('docs/prevention_plan.md').include?('/api/prevention/plan') &&
       read_utf8('docs/prevention_plan.md').include?('53'))
assert('run_unit_tests_defense_modules',
       %w[phishing_awareness_test.rb load_harness_test.rb passive_mitm_audit_test.rb
          prevention_plan_test.rb].all? { |f| read_utf8('test/run_unit_tests.rb').include?(f) })
assert('rakefile_defense_tasks',
       %w[test_phishing_awareness test_load_harness test_passive_mitm_audit test_prevention_plan]
         .all? { |t| read_utf8('Rakefile').include?(t) })
assert('ci_defense_syntax',
       %w[phishing_awareness.rb load_harness.rb passive_mitm_audit.rb prevention_plan.rb]
         .all? { |f| ci.include?(f) })
assert('report_sections_still_53_defense', NetworkAnalyzer::ReportBuilder::SECTIONS.size == 53)

# ── Prompt 1: Monitor skoru yalnızca gerçek tarama sonrası ─────────────
assert('monitor_default_not_evaluated',
       index.include?('id="sec-score">henüz değerlendirilmedi') &&
       index[/id="sec-bar"[^>]*width:0%/].to_s.length.positive? &&
       index.include?('id="sec-threat-label"') &&
       %w[sec-grade sec-confirmed-count sec-potential-count sec-grade-cap sec-source-time]
         .all? { |id| index.include?("id=\"#{id}\"") })
assert('monitor_js_evaluated_gate',
       app_js.include?('data.evaluated === true') &&
       app_js.include?('henüz değerlendirilmedi'))
assert('monitor_summary_ui_wired',
       app_js.include?('data.grade') && app_js.include?('data.numeric_grade') &&
       app_js.include?('data.grade_cap_reason') &&
       app_js.include?('data.confirmed_count') && app_js.include?('data.potential_count') &&
       app_js.include?('data.score_source') && app_js.include?('data.score_at') &&
       app_js.include?("sabitlendi:") && app_js.include?('monitorCapReason') &&
       app_js.include?('confirmed bulgu nedeniyle'))
assert('metrics_summary_fields_exposed',
       dashboard_src[/get '\/api\/metrics'.*?confirmed_count: evaluated \? summary\[:confirmed_count\]/m].to_s.length > 10 &&
       dashboard_src.include?('potential_count: evaluated ? summary[:potential_count]') &&
       dashboard_src.include?('grade_cap_reason: evaluated ? summary[:grade_cap_reason]') &&
       dashboard_src.include?('score_source:  evaluated ? score_source : nil') &&
       dashboard_src.include?('score_at:      evaluated ? score_at : nil') &&
       dashboard_src.include?('STATE[:score_context] = {') &&
       dashboard_src.include?("source: 'vuln'") &&
       dashboard_src.include?("source: 'alerts'") &&
       dashboard_src.include?("source: 'security_scan'"))
assert('metrics_evaluated_gate',
       dashboard_src.include?('def self.mark_evaluation_completed!') &&
       dashboard_src.include?('def self.evaluation_state') &&
       dashboard_src[/get '\/api\/metrics'.*?evaluated:     evaluated/m].to_s.length > 10 &&
       dashboard_src[/threat_score:\s+evaluated\s+\?/].to_s.length > 10 &&
       dashboard_src.include?('threat_score: nil, evaluated: false'))
assert('evaluation_sources_marked',
       dashboard_src.scan('mark_evaluation_completed!').length >= 4 &&
       dashboard_src.include?('mark_evaluation_completed!(:nmap)') &&
       dashboard_src.include?('mark_evaluation_completed!(:portscan)') &&
       dashboard_src.include?('mark_evaluation_completed!(:vuln)'))

# ── Prompt 2: pasif NVD/CPE + aktif AttackBase doğrulama ──────────────
cve_src = read_utf8('lib/network_analyzer/cve_engine.rb')
finding_src = read_utf8('lib/network_analyzer/finding_aggregator.rb')
assert('cve_ui_controls',
       %w[cve-status cve-product cve-version cve-consent cve-download-btn cve-import-btn cve-results
          vuln-verify-action vuln-verify-target vuln-verify-consent vuln-verify-authorized
          vuln-verify-result].all? { |id| index.include?("id=\"#{id}\"") } &&
       index.include?('Aktif Doğrulama (AttackBase'))
assert('cve_ui_hooks',
       app_js.include?('window.importCveFeed') && app_js.include?('window.matchCve') &&
       app_js.include?('/api/cve/import') && app_js.include?('window.runVulnVerify') &&
       app_js.include?('window.loadVulnVerifications') &&
       app_js.include?('/api/vuln/verify') && app_js.include?('/api/vuln/verifications'))
assert('cve_passive_engine',
       cve_src.include?('import_json!') && cve_src.include?('download_feed!') &&
       cve_src.include?('banner_to_cpe') && cve_src.include?('match_service') &&
       cve_src.include?("confidence: 'potential'") && cve_src.include?('cpe_ranges') &&
       cve_src.include?('require \'sqlite3\''))
assert('cve_import_route_gated',
       dashboard_src.include?("post '/api/cve/import'") &&
       dashboard_src[/post '\/api\/cve\/import'.*?explicit_consent\?\(body\)/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/cve\/import'.*?download_feed!/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/cve\/import'.*?audit_action/m].to_s.length > 10)
assert('vuln_active_verify_reuses_attack_base',
       dashboard_src.include?('VULN_VERIFY_ACTIONS = %w[') &&
       %w[admin_surface_probe http_methods_audit security_header_audit tls_configuration_audit]
         .all? { |a| dashboard_src.include?(a) } &&
       dashboard_src[/post '\/api\/vuln\/verify'.*?AttackBase\.run/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/vuln\/verify'.*?explicit_consent\?\(body\)/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/vuln\/verify'.*?AuthzScope\.authorized\?/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/vuln\/verify'.*?audit_action/m].to_s.length > 10 &&
       dashboard_src.include?("confidence: 'confirmed'") &&
       finding_src.include?('from_vuln_verifications') &&
       finding_src.include?("source: f[:source] || 'attack_base'"))

# ── Prompt 3: statik analiz + IOC itibarı (asla "temiz" değil) ────────
file_src = read_utf8('lib/network_analyzer/file_analyzer.rb')
malware_src = read_utf8('lib/network_analyzer/malware_ioc_scanner.rb')
assert('malware_static_ui_controls',
       %w[file-paths file-yara-rules file-strings file-reputation file-online file-result
          malware-query-indicator malware-query-kind malware-query-online malware-query-btn
          malware-query-result].all? { |id| index.include?("id=\"#{id}\"") })
assert('malware_static_js_hooks',
       file_js.include?('query_reputation') && file_js.include?('online') &&
       file_js.include?('/api/file/analyze') &&
       app_js.include?('window.queryMalwareIoc') && app_js.include?('window.loadMalwareReputation') &&
       app_js.include?('/api/malware/query') && app_js.include?('/api/malware/reputation'))
assert('file_static_analysis_fields',
       %w[trailing_data extract_registry_keys analyze_image parse_elf_imports parse_pe_imports
          ioc_candidates].all? { |f| file_src.include?(f) } &&
       file_src.include?('parse_elf_sections') && file_src.include?('exif'))
assert('ioc_never_clean_and_hash_only',
       malware_src.include?('never_clean: true') && malware_src.include?('query_indicator') &&
       malware_src.include?("'query' => 'get_info'") && malware_src.include?('Auth-Key') &&
       !malware_src.include?('multipart') && malware_src.include?("confidence: 'unknown'"))
assert('malware_query_route_gated',
       dashboard_src.include?("post '/api/malware/query'") &&
       dashboard_src.include?("get '/api/malware/reputation'") &&
       dashboard_src[/post '\/api\/malware\/query'.*?query_indicator/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/malware\/query'.*?never_clean: true/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/malware\/query'.*?AuthzScope\.authorized\?/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/malware\/query'.*?audit_action/m].to_s.length > 10)
assert('malware_docs_and_readme',
       File.file?(File.join(ROOT, 'docs/malware_analysis.md')) &&
       read_utf8('docs/malware_analysis.md').include?('never_clean') &&
       read_utf8('docs/malware_analysis.md').include?('confidence: "unknown"') &&
       readme.include?('docs/malware_analysis.md'))

# ── Prompt 5: CAPEv2 dinamik analiz + IOC yeniden kullanımı ────────────
cape_src = read_utf8('lib/network_analyzer/cape_client.rb')
assert('cape_ui_controls',
       %w[cape-status cape-path cape-query-ioc cape-consent cape-authorized cape-btn
          cape-stop-btn cape-result cape-timeline].all? { |id| index.include?("id=\"#{id}\"") })
assert('cape_js_hooks',
       %w[window.loadCapeStatus window.loadCapeTasks window.startCapeAnalysis
          window.stopCapeAnalysis pollCape renderCapeTimeline].all? { |h| app_js.include?(h) } &&
       %w[/api/cape/status /api/cape/tasks /api/cape/submit /api/cape/cancel/].all? { |r| app_js.include?(r) })
assert('cape_client_endpoints',
       cape_src.include?('/tasks/create/file') && cape_src.include?('/tasks/status/') &&
       cape_src.include?('/tasks/report/') &&
       %w[signatures domains hosts processes dropped timeline].all? { |f| cape_src.include?(f) } &&
       cape_src.include?('cape_tasks') && cape_src.include?('cape_timeline') &&
       cape_src.include?('query_indicator') && cape_src.include?('cape_not_configured'))
assert('cape_routes_gated',
       %w[/api/cape/status /api/cape/tasks /api/cape/submit /api/cape/cancel/].all? { |r| dashboard_src.include?(r) } &&
       dashboard_src[/post '\/api\/cape\/submit'.*?explicit_consent\?\(body\)/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/cape\/submit'.*?AuthzScope\.authorized\?/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/cape\/submit'.*?audit_action/m].to_s.length > 10 &&
       dashboard_src[/post '\/api\/cape\/submit'.*?CapeClient\.analyze_file/m].to_s.length > 10)
assert('cape_docs_and_readme',
       File.file?(File.join(ROOT, 'docs/cape_integration.md')) &&
       read_utf8('docs/cape_integration.md').include?('/tasks/create/file') &&
       read_utf8('docs/cape_integration.md').include?('/tasks/report/') &&
       read_utf8('docs/cape_integration.md').include?('cape_not_configured') &&
       readme.include?('docs/cape_integration.md'))

# ── Yeni testler / Rake / CI / kılavuz kablolaması ────────────────────
assert('run_unit_tests_new_layers',
       %w[cve_engine_test.rb malware_ioc_scanner_test.rb cape_client_test.rb]
         .all? { |f| read_utf8('test/run_unit_tests.rb').include?(f) })
assert('rakefile_new_layers',
       %w[test_cve_engine test_malware_ioc test_cape].all? { |t| read_utf8('Rakefile').include?(t) })
assert('ci_new_layer_syntax',
       %w[cve_engine.rb malware_ioc_scanner.rb cape_client.rb file_analyzer.rb finding_aggregator.rb]
         .all? { |f| ci.include?(f) })
assert('guide_new_layers',
       guide.include?('Pasif NVD/CPE') && guide.include?('Aktif Doğrulama') &&
       guide.include?('Statik Analiz ve İtibar') && guide.include?('CAPEv2 Dinamik Analiz') &&
       guide.include?('CAPEv2 Kurulum Rehberi') &&
       guide.include?('/api/cve/import') && guide.include?('/api/vuln/verify') &&
       guide.include?('/api/malware/query') && guide.include?('/api/cape/submit'))
assert('readme_new_layers',
       readme.include?('sqlite3') && readme.include?('CAPEv2') &&
       readme.include?('Pasif NVD/CPE') && readme.include?('Statik Analiz') &&
       readme.include?('docs/malware_analysis.md') && readme.include?('docs/cape_integration.md'))
assert('sqlite3_required_dependency',
       read_utf8('Gemfile').include?("gem 'sqlite3'") &&
         !read_utf8('Gemfile')[/group :optional do.*?^end/m].to_s.include?('sqlite3'))
assert('cve_driver_warning_surface',
       cve_src.include?('SQLITE_LOAD_ERROR') && cve_src.include?('sqlite_driver_error') &&
         cve_src.include?('sqlite_warning') && cve_src.include?('warning_code') &&
         cve_src.include?('sqlite3_unavailable') &&
         dashboard_src.include?('cve_warning_code') &&
         dashboard_src.include?('unavailable_sqlite3_driver') &&
         read_utf8('views/index.erb').include?('sec-cve-warning') &&
         app_js.include?('sec-cve-warning') && app_js.include?('cve_warning') &&
         read_utf8('public/js/app.js').include?('cve_warning_code') &&
         guide.include?('sqlite3_unavailable') && readme.include?('sqlite3_unavailable'))
assert('report_sections_still_53_new_layers', NetworkAnalyzer::ReportBuilder::SECTIONS.size == 53)

# CI listesindeki test dosyaları mevcut mu?
run_file = read_utf8('test/run_unit_tests.rb')
listed = run_file.scan(%r{test/[a-z0-9_]+_test\.rb}).uniq
missing = listed.reject { |rel| File.file?(File.join(ROOT, rel)) }
assert('ci_test_files_exist', missing.empty?, "missing=#{missing.inspect}")

# Prompt D: confidence tabanlı Monitor Security Score ağırlıkları
monitor_score_src = read_utf8('lib/network_analyzer/monitor_score.rb')
monitor_doc = read_utf8('docs/monitor_score.md')
assert('monitor_score_module_wired',
       %w[test/monitor_score_test.rb].all? { |f| run_file.include?(f) } &&
       read_utf8('Rakefile').include?('test_monitor_score') &&
       ci.include?('monitor_score.rb') &&
       dashboard_src.include?("require_relative 'monitor_score'") &&
       dashboard_src.include?('MonitorScore.vulnerability_summary') &&
       dashboard_src.include?('MonitorScore.confirmed_findings_for') &&
       dashboard_src.include?('MonitorScore.merge_confirmed_findings') &&
       monitor_score_src.include?('def confirmed_findings_for') &&
       monitor_score_src.include?('def control_identity') &&
       monitor_score_src.include?('def merge_confirmed_findings') &&
       monitor_score_src.include?('def grade_cap_for') &&
       monitor_score_src.include?('def grade_cap_reason_for') &&
       monitor_score_src.include?('confirmed_count: confirmed_count') &&
       monitor_score_src.include?('potential_count: list.length - confirmed_count') &&
       dashboard_src.include?('numeric_grade: scored_vulns[:numeric_grade]') &&
       dashboard_src.include?('grade_cap: scored_vulns[:grade_cap]') &&
       dashboard_src.include?('grade_cap_reason: scored_vulns[:grade_cap_reason]') &&
       dashboard_src.include?('confirmed_count: scored_vulns[:confirmed_count]') &&
       dashboard_src.include?('potential_count: scored_vulns[:potential_count]') &&
       read_utf8('lib/network_analyzer/vulnerability_scanner.rb').include?("require_relative 'monitor_score'"))
assert('monitor_score_weight_policy',
       monitor_score_src.include?("'critical' => 40") &&
       monitor_score_src.include?("'high' => 22") &&
       monitor_score_src.include?("'medium' => 10") &&
       monitor_score_src.include?("'low' => 4") &&
       monitor_score_src.include?("'info' => 1") &&
       monitor_score_src.include?('POTENTIAL_FACTOR = 0.25') &&
       monitor_score_src.include?("raw.to_s.strip.downcase == 'confirmed' ? 'confirmed' : 'potential'") &&
       read_utf8('lib/network_analyzer/vulnerability_scanner.rb').include?("confidence: 'potential'"))
assert('monitor_score_doc_table',
       monitor_doc.include?('| `confirmed`') &&
       monitor_doc.include?('| `potential`') &&
       monitor_doc.include?('5.5') && monitor_doc.include?('2.5') &&
       monitor_doc.include?('0.25') &&
       monitor_doc.include?('97.5') && monitor_doc.include?('1.5') &&
       monitor_doc.include?('87.5') && monitor_doc.include?('90.0') &&
       monitor_doc.include?('control') && monitor_doc.include?('CVE') &&
       monitor_doc.include?('confirmed_finding_count') &&
       monitor_doc.include?('results[:confirmed_finding_count]') &&
       monitor_doc.include?('confirmed_replaced_count') &&
       monitor_doc.include?('numeric_grade') &&
       monitor_doc.include?('grade_cap_reason') &&
       monitor_doc.include?('confirmed_count') &&
       monitor_doc.include?('potential_count') &&
       monitor_doc.include?('score_source') &&
       monitor_doc.include?('score_at') &&
       monitor_doc.include?('Monitor arayüzüne bağlama') &&
       monitor_doc.include?('grade_cap') &&
       monitor_doc.include?('En fazla **C**') &&
       monitor_doc.include?('En fazla **B**'))

puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
