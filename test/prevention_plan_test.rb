# encoding: UTF-8
# test/prevention_plan_test.rb
# Gerçek bulgulardan deterministik önleme planı üretimi birim testleri.
# Sahte bulgu/öneri üretilmediği, SLA eşlemeleri, sıralama, owner/due_date
# alanlarının boş olduğu ve kaynak modül + zaman damgası referansları doğrulanır.
require 'json'
require_relative '../lib/network_analyzer/prevention_plan'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

PP = NetworkAnalyzer::PreventionPlan
NOW = '2026-01-02T03:04:05Z'

# -- Durum ve eşleme tablosu -------------------------------------------------
st = PP.status
assert('status_ok', st[:available] == true && st[:deterministic] == true && st[:simulated] == false &&
       st[:owner_blank] == true && st[:due_date_blank] == true &&
       st[:source_modules].values.include?('PhishingAwareness') &&
       st[:source_modules].values.include?('LoadHarness') &&
       st[:source_modules].values.include?('PassiveMitmAudit'), st.inspect)
assert('status_note', st[:note].include?('yalnızca gerçek') && st[:note].include?('uydurulmaz'))

critical = PP.mapping_for('critical_cve')
assert('mapping_critical_cve_48h', critical[:sla_hours] == 48 && critical[:recommendation].include?('48 saat') &&
       critical[:scope] == 'vulnerability', critical.inspect)
assert('mapping_high_phishing_72h', PP.mapping_for('phishing_click_high')[:sla_hours] == 72 &&
       PP.mapping_for('phishing_click_high')[:recommendation].include?('farkındalık'))
assert('mapping_medium_phishing_7d', PP.mapping_for('phishing_click_medium')[:sla_hours] == 168)
assert('mapping_low_phishing_14d', PP.mapping_for('phishing_click_low')[:sla_hours] == 336)
assert('mapping_malware_24h', PP.mapping_for('malware_ioc')[:sla_hours] == 24)
assert('mapping_arp_24h', PP.mapping_for('arp_duplicate_ip')[:sla_hours] == 24)
assert('mapping_unknown_nil', PP.mapping_for('bilinmeyen_tip').nil? && PP.mapping_for('').nil?)

# -- Boş / geçersiz veri: öneri uydurulmaz -----------------------------------
empty = PP.generate({}, generated_at: NOW)
assert('empty_no_actions', empty[:status] == 'ok' && empty[:total] == 0 && empty[:actions] == [] &&
       empty[:fabricated] == false && empty[:simulated] == false &&
       empty[:empty_note].include?('öneri üretilmedi') &&
       empty[:empty_note].include?('"güvenli" hükmü değildir'), empty.inspect)
assert('nil_dataset_safe', PP.generate(nil, generated_at: NOW)[:total] == 0)
assert('array_dataset_safe', PP.generate([], generated_at: NOW)[:total] == 0)

# Sadece tamamlanmamış / bulgusuz kayıtlar: öneri yok
incomplete = PP.generate({
  findings: { findings: [] },
  malware_tasks: [{ status: 'error', target: 'h1', findings: [{ type: 'yara', severity: 'high', indicator: 'x' }] }],
  phishing_campaigns: [{ status: 'cancelled', delivered: 10, departments: [{ department: 'X', sent: 10, clicked_unique: 5 }] },
                       { status: 'completed', delivered: 0, departments: [{ department: 'X', sent: 10, clicked_unique: 5 }] }],
  tests: { load_harness: [{ status: 'cancelled', url: 'http://127.0.0.1/', protection_detected: true }] },
  mitm_audits: [{ status: 'error', target: '127.0.0.1', findings: [{ type: 'hsts_missing', severity: 'medium' }] }]
}, generated_at: NOW)
assert('incomplete_results_ignored', incomplete[:total] == 0 && incomplete[:actions].empty?, incomplete[:actions].inspect)

# -- Tam veri havuzu: gerçek bulgulardan eşleme ------------------------------
dataset = {
  findings: {
    findings: [
      { severity: 'critical', cve: 'CVE-2024-1111', title: 'Kritik uzaktan kod çalıştırma',
        target: '192.0.2.10', source: 'nessus', observed_at: '2026-01-01T10:00:00Z' },
      { severity: 'high', cve: 'CVE-2024-2222', title: 'Yüksek öncelikli bulgu',
        target: '192.0.2.10', source: 'nmap', recorded_at: '2026-01-01T11:00:00Z' },
      { severity: 'low', title: 'TLS zayıf protokol', target: '192.0.2.11',
        service: 'https', found_at: '2026-01-01T12:00:00Z' },
      { severity: 'medium', title: 'Eksik HSTS başlığı', target: '192.0.2.11',
        found_at: '2026-01-01T12:30:00Z' },
      { severity: 'high', title: 'Genel yapılandırma', target: '192.0.2.12',
        found_at: '2026-01-01T13:00:00Z' }
    ],
    total: 5, counts: { 'critical' => 1, 'high' => 2, 'medium' => 1, 'low' => 1 }
  },
  vulnerabilities: [
    { severity: 'critical', cve: 'CVE-2024-1111', title: 'Kritik uzaktan kod çalıştırma (kopya)',
      target: '192.0.2.10', source: 'openvas', observed_at: '2026-01-01T10:00:00Z' }
  ],
  malware_tasks: [
    { status: 'completed', target: 'host-1', finished_at: '2026-01-01T14:00:00Z',
      findings: [
        { type: 'yara_match', severity: 'high', indicator: '/tmp/kotu.bin',
          evidence: 'rule: Malware_Test', found_at: '2026-01-01T14:05:00Z' }
      ] }
  ],
  phishing_campaigns: [
    { campaign_id: 'camp-1', status: 'completed', delivered: 10,
      finished_at: '2026-01-01T15:00:00Z',
      departments: [
        { department: 'Finans', sent: 10, clicked_unique: 4, click_rate: 0.4 },
        { department: 'İK', sent: 5, clicked_unique: 0, click_rate: 0.0 },
        { department: 'Operasyon', sent: 20, clicked_unique: 3, click_rate: 0.15 },
        { department: 'Hukuk', sent: 20, clicked_unique: 1, click_rate: 0.05 }
      ] }
  ],
  tests: {
    load_harness: [
      { status: 'completed', url: 'http://127.0.0.1:8080/', started_at: '2026-01-01T16:00:00Z',
        protection_detected: true, protection_markers: ['waf:cloudflare', 'challenge:captcha'],
        totals: { total_requests: 100, connection_errors: 0, status_counts: { '200' => 100 } } },
      { status: 'completed', url: 'http://127.0.0.1:8081/', started_at: '2026-01-01T16:10:00Z',
        protection_detected: false,
        totals: { total_requests: 100, connection_errors: 60, status_counts: { '200' => 40 } } },
      { status: 'completed', url: 'http://127.0.0.1:8082/', started_at: '2026-01-01T16:20:00Z',
        protection_detected: false,
        totals: { total_requests: 100, connection_errors: 0,
                  status_counts: { '200' => 40, '429' => 30, '503' => 30 } } },
      { status: 'completed', url: 'http://127.0.0.1:8083/', started_at: '2026-01-01T16:30:00Z',
        protection_detected: false,
        totals: { total_requests: 100, connection_errors: 0, status_counts: { '200' => 100 } } }
    ]
  },
  mitm_audits: [
    { status: 'completed', target: '192.0.2.20', audited_at: '2026-01-01T17:00:00Z',
      findings: [
        { type: 'arp_duplicate_ip', severity: 'high', target: '192.168.1.1',
          detail: 'Aynı IP iki MAC', macs: ['AA:BB:CC:DD:EE:01', 'AA:BB:CC:DD:EE:02'],
          observed_at: '2026-01-01T17:00:05Z' },
        { type: 'cert_expired', severity: 'critical', target: '192.0.2.20',
          detail: 'Sertifika süresi geçmiş', observed_at: '2026-01-01T17:00:06Z' },
        { type: 'hsts_missing', severity: 'medium', target: '192.0.2.20',
          detail: 'HSTS yok', observed_at: '2026-01-01T17:00:07Z' },
        { type: 'bilinmeyen_mitm_tipi', severity: 'critical', target: '192.0.2.20',
          detail: 'Eşlemesi olmayan bulgu', observed_at: '2026-01-01T17:00:08Z' }
      ] }
  ]
}

plan = PP.generate(dataset, generated_at: NOW)
actions = plan[:actions]
by_type = actions.group_by { |a| a[:finding_type] }

assert('plan_total_and_counts',
       plan[:status] == 'ok' && plan[:generated_at] == NOW && plan[:deterministic] == true &&
       plan[:fabricated] == false && plan[:simulated] == false &&
       plan[:owner_blank] == true && plan[:due_date_blank] == true &&
       plan[:total] == actions.length && actions.length == 15 &&
       plan[:counts] == { 'critical' => 2, 'high' => 7, 'medium' => 4, 'low' => 2, 'info' => 0 },
       "total=#{plan[:total]} counts=#{plan[:counts].inspect} types=#{by_type.keys.inspect}")

# Zafiyet eşlemeleri
assert('cve_critical_action_48h',
       by_type['critical_cve'].length == 1 &&
       by_type['critical_cve'][0][:cve] == 'CVE-2024-1111' &&
       by_type['critical_cve'][0][:sla_hours] == 48 &&
       by_type['critical_cve'][0][:sla_label] == '48 saat' &&
       by_type['critical_cve'][0][:severity] == 'critical' &&
       by_type['critical_cve'][0][:target] == '192.0.2.10' &&
       by_type['critical_cve'][0][:source_module] == 'vuln_findings' &&
       by_type['critical_cve'][0][:source_timestamp] == '2026-01-01T10:00:00Z' &&
       by_type['critical_cve'][0][:sources] == ['vuln_findings'], by_type['critical_cve'][0].inspect)
crit_action = by_type['critical_cve'] && by_type['critical_cve'][0]
assert('cve_critical_source_and_timestamp',
       crit_action && crit_action[:source_timestamp] == '2026-01-01T10:00:00Z' &&
       crit_action[:timestamp_basis] == 'source' &&
       crit_action[:source_label] == 'VulnScanner / Findings' &&
       crit_action[:recommendation].include?('48 saat') &&
       !crit_action[:recommendation].to_s.empty?)
assert('cve_deduped_by_cve_target', by_type['critical_cve'].length == 1)
assert('cve_high_action_7d', by_type['high_cve'].length == 1 &&
       by_type['high_cve'][0][:cve] == 'CVE-2024-2222' && by_type['high_cve'][0][:sla_hours] == 168 &&
       by_type['high_cve'][0][:source_timestamp] == '2026-01-01T11:00:00Z')
assert('vuln_non_cve_mapping',
       by_type['tls_finding'].length == 1 && by_type['tls_finding'][0][:sla_hours] == 168 &&
       by_type['web_header_finding'].length == 1 && by_type['web_header_finding'][0][:sla_hours] == 168 &&
       by_type['vulnerability_finding'].length == 1 && by_type['vulnerability_finding'][0][:target] == '192.0.2.12')

# Malware / IOC
mal = by_type['malware_ioc']
assert('malware_ioc_action',
       mal && mal.length == 1 && mal[0][:severity] == 'high' && mal[0][:sla_hours] == 24 &&
       mal[0][:sla_label] == '24 saat' && mal[0][:source_module] == 'malware_ioc' &&
       mal[0][:source_label] == 'Malware/IOC' && mal[0][:target] == '/tmp/kotu.bin' &&
       mal[0][:source_timestamp] == '2026-01-01T14:05:00Z' &&
       mal[0][:evidence_summary].include?('/tmp/kotu.bin') &&
       mal[0][:evidence_summary].include?('Malware_Test'),
       mal.inspect)

# Phishing departman toplamları: bireysel veri yok, eşikler doğru
assert('phishing_click_thresholds',
       by_type['phishing_click_high'].length == 1 &&
       by_type['phishing_click_high'][0][:target] == 'Finans' &&
       by_type['phishing_click_high'][0][:title].include?('%40.0') &&
       by_type['phishing_click_high'][0][:sla_hours] == 72 &&
       by_type['phishing_click_medium'].length == 1 &&
       by_type['phishing_click_medium'][0][:target] == 'Operasyon' &&
       by_type['phishing_click_medium'][0][:sla_hours] == 168 &&
       by_type['phishing_click_low'].length == 1 &&
       by_type['phishing_click_low'][0][:target] == 'Hukuk' &&
       by_type['phishing_click_low'][0][:sla_hours] == 336,
       by_type.select { |k, _| k.to_s.start_with?('phishing') }.transform_values { |v| v.map { |a| [a[:target], a[:sla_hours]] } }.inspect)
assert('phishing_zero_click_skipped', actions.none? { |a| a[:target] == 'İK' })
phish = by_type['phishing_click_high'][0]
assert('phishing_source_and_aggregate_only',
       phish[:source_module] == 'phishing_awareness' &&
       phish[:source_timestamp] == '2026-01-01T15:00:00Z' &&
       phish[:evidence_summary].include?('bireysel sonuç yok') &&
       phish[:evidence_summary].include?('camp-1') &&
       !phish[:evidence_summary].include?('@'))

# Yük testi: WAF, bağlantı hatası, 429/503, temiz koşu yok
load_types = actions.select { |a| a[:source_module] == 'load_harness' }
assert('load_protection_detected_action',
       by_type['load_protection_detected'].length == 1 &&
       by_type['load_protection_detected'][0][:target] == 'http://127.0.0.1:8080/' &&
       by_type['load_protection_detected'][0][:severity] == 'medium' &&
       by_type['load_protection_detected'][0][:sla_hours] == 168 &&
       by_type['load_protection_detected'][0][:evidence_summary].include?('waf:cloudflare') &&
       by_type['load_protection_detected'][0][:source_timestamp] == '2026-01-01T16:00:00Z')
assert('load_connection_error_action',
       by_type['load_connection_error_high'].length == 1 &&
       by_type['load_connection_error_high'][0][:target] == 'http://127.0.0.1:8081/' &&
       by_type['load_connection_error_high'][0][:severity] == 'high' &&
       by_type['load_connection_error_high'][0][:sla_hours] == 72 &&
       by_type['load_connection_error_high'][0][:title].include?('%60.0') &&
       by_type['load_connection_error_high'][0][:evidence_summary].include?('bağlantı hatası=60'),
       by_type['load_connection_error_high'][0].inspect)
assert('load_overload_action',
       by_type['load_overload_5xx_429'].length == 1 &&
       by_type['load_overload_5xx_429'][0][:target] == 'http://127.0.0.1:8082/' &&
       by_type['load_overload_5xx_429'][0][:severity] == 'high' &&
       by_type['load_overload_5xx_429'][0][:sla_hours] == 168 &&
       by_type['load_overload_5xx_429'][0][:title].include?('%60.0') &&
       by_type['load_overload_5xx_429'][0][:evidence_summary].include?('429/503=60'),
       by_type['load_overload_5xx_429'][0].inspect)
assert('load_clean_run_skipped', load_types.none? { |a| a[:target] == 'http://127.0.0.1:8083/' } &&
       load_types.length == 3)

# MITM bulguları; eşlemesi olmayan tip atlanır
assert('mitm_actions_mapped',
       by_type['arp_duplicate_ip'].length == 1 && by_type['arp_duplicate_ip'][0][:sla_hours] == 24 &&
       by_type['arp_duplicate_ip'][0][:severity] == 'high' &&
       by_type['arp_duplicate_ip'][0][:evidence_summary].include?('AA:BB:CC:DD:EE:01') &&
       by_type['cert_expired'].length == 1 && by_type['cert_expired'][0][:sla_hours] == 48 &&
       by_type['cert_expired'][0][:severity] == 'critical' &&
       by_type['hsts_missing'].length == 1 && by_type['hsts_missing'][0][:sla_hours] == 168 &&
       by_type['hsts_missing'][0][:severity] == 'medium' &&
       by_type['hsts_missing'][0][:source_module] == 'passive_mitm_audit')
assert('mitm_unknown_type_not_fabricated', !by_type.key?('bilinmeyen_mitm_tipi') &&
       actions.none? { |a| a[:title].to_s.include?('Eşlemesi olmayan') })

# Sıralama, owner/due_date, kaynak referansları
ranks = actions.map { |a| PP::RANK[a[:severity]] }
assert('actions_sorted_by_severity', ranks == ranks.sort,
       actions.map { |a| a[:severity] }.inspect)
assert('critical_actions_first', actions.first(2).all? { |a| a[:severity] == 'critical' })
assert('all_owner_due_date_blank',
       actions.all? { |a| a[:owner] == '' && a[:due_date] == '' &&
                           a[:owner_blank] == true && a[:due_date_blank] == true &&
                           a[:requires_manual_assignment] == true && a[:status] == 'open' })
assert('all_have_source_and_timestamp',
       actions.all? { |a| !a[:source_module].to_s.empty? && PP::SOURCE_MODULES.key?(a[:source_module]) &&
                           !a[:source_label].to_s.empty? && !a[:recommendation].to_s.empty? &&
                           a[:source_timestamp].to_s.length > 0 && a[:timestamp_basis] == 'source' })
assert('all_have_id_and_unique_ids', actions.all? { |a| a[:id].to_s.length == 16 } &&
       actions.map { |a| a[:id] }.uniq.length == actions.length)
assert('phishing_department_no_personal_data',
       actions.select { |a| a[:source_module] == 'phishing_awareness' }.all? do |a|
         !a[:evidence_summary].to_s.match?(/@/) && !a[:title].to_s.match?(/@/)
       end)

# Determinizm: aynı girdi + aynı generated_at -> aynı çıktı
plan2 = PP.generate(dataset, generated_at: NOW)
assert('plan_deterministic', plan2[:actions] == plan[:actions] &&
       plan2[:total] == plan[:total] && plan2[:counts] == plan[:counts])

# Kaynak zaman damgası olmayan bulgu plan zamanını kullanır (uydurma zaman değil)
no_ts = PP.generate({ mitm_audits: [{ status: 'completed', target: '127.0.0.1',
                                      findings: [{ type: 'dns_mismatch', severity: 'high', target: '127.0.0.1' }] }] },
                    generated_at: NOW)
a = no_ts[:actions][0]
assert('missing_source_timestamp_falls_back_to_generated_at',
       no_ts[:total] == 1 && a[:source_timestamp] == NOW && a[:timestamp_basis] == 'plan_generated_at' &&
       a[:sla_hours] == 24 && a[:owner] == '' && a[:due_date] == '', a.inspect)

# Eksik severity varsayılanları: MITM tipine göre, malware high, zafiyet bilgi
defaults = PP.generate({
  mitm_audits: [{ status: 'completed', target: '127.0.0.1', findings: [
    { type: 'cert_expired' }, { type: 'hsts_short_max_age' }
  ] }],
  malware_tasks: [{ status: 'completed', target: 'h', findings: [{ indicator: 'x' }] }]
}, generated_at: NOW)
def_types = defaults[:actions].each_with_object({}) { |x, h| h[x[:finding_type]] = x[:severity] }
assert('default_severities', def_types['cert_expired'] == 'critical' &&
       def_types['hsts_short_max_age'] == 'low' && def_types['malware_ioc'] == 'high', def_types.inspect)

puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
