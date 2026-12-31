# encoding: UTF-8
# test/monitor_score_test.rb
# Monitor Security Score ağırlık politikası regresyon testleri:
# - confirmed bulgular tam ağırlıkla cezalandırılır.
# - potential bulgular aynı severity ağırlığının %25'i ile cezalandırılır.
# - confidence alanı olmayan bulgular fail-closed olarak potential sayılır.
require_relative '../lib/network_analyzer/monitor_score'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

MS = NetworkAnalyzer::MonitorScore

full_expected = { 'critical' => 40.0, 'high' => 22.0, 'medium' => 10.0, 'low' => 4.0, 'info' => 1.0 }
potential_expected = { 'critical' => 10.0, 'high' => 5.5, 'medium' => 2.5, 'low' => 1.0, 'info' => 0.25 }

full_expected.each do |sev, weight|
  got = MS.finding_penalty(severity: sev, confidence: 'confirmed')
  assert("confirmed_#{sev}_weight", (got - weight).abs < 0.001, "got=#{got} expected=#{weight}")
end

potential_expected.each do |sev, weight|
  got = MS.finding_penalty(severity: sev, confidence: 'potential')
  assert("potential_#{sev}_weight", (got - weight).abs < 0.001, "got=#{got} expected=#{weight}")
end

missing = MS.finding_penalty(severity: 'medium')
assert('missing_confidence_defaults_to_potential',
       MS.confidence_for(severity: 'medium') == 'potential' && (missing - 2.5).abs < 0.001,
       "penalty=#{missing}")

# Prompt A senaryosu 92.45.62.51: tek medium pasif gözlem (confidence yok -> potential)
single = MS.vulnerability_summary([{ severity: 'medium', title: 'Missing HTTP security headers' }])
assert('single_medium_potential_score',
       single[:score] == 97.5 && single[:threat_score] == 2.5 && single[:grade] == 'A',
       single.inspect)

# Prompt A/2 senaryosu loopback OpenSSH: 25 potential CVE (2 critical, 7 high, 16 medium)
cves = (Array.new(2) { |i| { severity: 'critical', confidence: 'potential', cve_id: "C#{i}" } } +
        Array.new(7) { |i| { severity: 'high', confidence: 'potential', cve_id: "H#{i}" } } +
        Array.new(16) { |i| { severity: 'medium', confidence: 'potential', cve_id: "M#{i}" } })
loopback = MS.vulnerability_summary(cves)
assert('loopback_25_potential_cves_not_zero',
       loopback[:total] == 25 &&
       (loopback[:penalty] - 98.5).abs < 0.001 &&
       loopback[:score] == 1.5 && loopback[:threat_score] == 98.5 && loopback[:grade] == 'F',
       loopback.inspect)

# confirmed critical (40) + potential critical (10) = 50 ceza -> skor 50 / D
mixed = MS.vulnerability_summary([
  { severity: 'critical', confidence: 'confirmed' },
  { severity: 'critical', confidence: 'potential' }
])
assert('mixed_confirmed_and_potential',
       mixed[:score] == 50.0 && mixed[:threat_score] == 50.0 && mixed[:grade] == 'D',
       mixed.inspect)

# AttackBase vuln_verifications -> sadece eşleşen hedefin confirmed bulguları
# alınır; potential olanlar ve tekrar eden aynı kontrol kayıtları sayılmaz.
confirmed_source = [
  { status: 'completed', target: '92.45.62.51', findings: [
    { target: '92.45.62.51', port: 443, title: 'Eksik güvenlik başlıkları',
      control: 'http_security_headers', severity: 'medium', confidence: 'confirmed',
      verification: 'attack_base_security_header_audit' },
    { target: '92.45.62.51', port: 443, title: 'Yok sayılmalı',
      control: 'other_control', severity: 'high', confidence: 'potential',
      verification: 'attack_base_other' }
  ] },
  { status: 'completed', target: '92.45.62.51', findings: [
    { target: '92.45.62.51', port: 443, title: 'Eksik güvenlik başlıkları (tekrar)',
      control: 'http_security_headers', severity: 'medium', confidence: 'confirmed',
      verification: 'attack_base_security_header_audit' }
  ] },
  { status: 'completed', target: '127.0.0.1', findings: [
    { target: '127.0.0.1', port: 2222, title: 'Başka hedef',
      control: 'http_security_headers', severity: 'critical', confidence: 'confirmed',
      verification: 'attack_base_other' }
  ] },
  { status: 'error', target: '92.45.62.51', findings: [
    { target: '92.45.62.51', port: 443, title: 'Hatalı kayıt',
      control: 'other_control', severity: 'critical', confidence: 'confirmed',
      verification: 'attack_base_other' }
  ] }
]
confirmed = MS.confirmed_findings_for('92.45.62.51', confirmed_source)
assert('confirmed_findings_selected_deduped',
       confirmed.length == 1 && confirmed[0][:confidence] == 'confirmed' &&
       confirmed[0][:control] == 'http_security_headers',
       confirmed.inspect)

passive_headers = {
  port: 443, title: 'Missing HTTP security headers', control: 'http_security_headers',
  severity: 'medium', confidence: 'potential'
}

# Aynı spesifik kontrol (HTTP security headers) -> potential confirmed ile
# DEĞİŞTİRİLİR, toplanmaz: tek medium confirmed = 10 ceza, skor 90 (sayısal A),
# ancak confirmed-medium grade tavanı B olduğu için nihai grade B.
merged_same = MS.merge_confirmed_findings([passive_headers], confirmed)
same_summary = MS.vulnerability_summary(merged_same)
assert('same_control_replaces_potential_not_sums',
       merged_same.length == 1 && MS.confidence_for(merged_same[0]) == 'confirmed' &&
       (same_summary[:penalty] - 10.0).abs < 0.001 &&
       same_summary[:score] == 90.0 && same_summary[:threat_score] == 10.0 &&
       same_summary[:numeric_grade] == 'A' && same_summary[:grade_cap] == 'B' &&
       same_summary[:grade_cap_reason] == 'confirmed-medium' &&
       same_summary[:confirmed_count] == 1 && same_summary[:potential_count] == 0 &&
       same_summary[:grade] == 'B',
       "merged=#{merged_same.inspect} summary=#{same_summary.inspect}")

# Aynı port + aynı severity ama FARKLI kontrol -> ayrı kalır ve toplanır:
# potential medium (2.5) + confirmed medium (10) = 12.5 ceza, skor 87.5 / B.
confirmed_other = {
  port: 443, title: 'HTTP OPTIONS riskli metotlar', control: 'http_options_risky_methods',
  severity: 'medium', confidence: 'confirmed'
}
merged_other = MS.merge_confirmed_findings([passive_headers], [confirmed_other])
other_summary = MS.vulnerability_summary(merged_other)
assert('different_control_same_port_severity_sums',
       merged_other.length == 2 && (other_summary[:penalty] - 12.5).abs < 0.001 &&
       other_summary[:score] == 87.5 && other_summary[:threat_score] == 12.5 &&
       other_summary[:grade] == 'B',
       "merged=#{merged_other.inspect} summary=#{other_summary.inspect}")

# Kontrol/CVE kimliği yoksa port+severity eşleşse bile birleştirilmez.
no_id_passive = { port: 443, severity: 'medium', confidence: 'potential', title: 'Pasif A' }
no_id_confirmed = { port: 443, severity: 'medium', confidence: 'confirmed', title: 'Aktif B' }
merged_no_id = MS.merge_confirmed_findings([no_id_passive], [no_id_confirmed])
assert('missing_identity_not_merged_by_port_severity',
       merged_no_id.length == 2 &&
       (MS.vulnerability_summary(merged_no_id)[:penalty] - 12.5).abs < 0.001,
       merged_no_id.inspect)

# Aynı kontrol farklı portta ayrı bulgudur.
passive_headers_80 = {
  port: 80, title: 'Missing HTTP security headers', control: 'http_security_headers',
  severity: 'medium', confidence: 'potential'
}
merged_diff_port = MS.merge_confirmed_findings([passive_headers_80], confirmed)
assert('same_control_different_port_not_merged',
       merged_diff_port.length == 2 &&
       (MS.vulnerability_summary(merged_diff_port)[:penalty] - 12.5).abs < 0.001,
       merged_diff_port.inspect)

# CVE kimliği eşleşirse potential->confirmed değişir; farklı CVE ayrı kalır.
cve_passive = { port: 22, cve_id: 'CVE-2024-0001', severity: 'critical',
                confidence: 'potential', title: 'CVE eşleşmesi' }
cve_confirmed = { port: 22, cve_id: 'cve-2024-0001', severity: 'critical',
                  confidence: 'confirmed', title: 'CVE doğrulandı' }
cve_other = { port: 22, cve_id: 'CVE-2024-0002', severity: 'critical',
              confidence: 'confirmed', title: 'Başka CVE' }
merged_cve_same = MS.merge_confirmed_findings([cve_passive], [cve_confirmed])
merged_cve_diff = MS.merge_confirmed_findings([cve_passive], [cve_other])
assert('cve_identity_match_and_distinct',
       merged_cve_same.length == 1 &&
       (MS.vulnerability_summary(merged_cve_same)[:penalty] - 40.0).abs < 0.001 &&
       merged_cve_diff.length == 2 &&
       (MS.vulnerability_summary(merged_cve_diff)[:penalty] - 50.0).abs < 0.001,
       "same=#{merged_cve_same.inspect} diff=#{merged_cve_diff.inspect}")

# Grade tavanı: confirmed high/critical en fazla C, confirmed medium en fazla B,
# confirmed low/info tavansız; tavan mevcut daha kötü sayısal grade'i iyileştirmez.
cap_high = MS.vulnerability_summary([{ severity: 'high', confidence: 'confirmed' }])
assert('confirmed_high_grade_cap_c',
       (cap_high[:penalty] - 22.0).abs < 0.001 && cap_high[:score] == 78.0 &&
       cap_high[:numeric_grade] == 'B' && cap_high[:grade_cap] == 'C' &&
       cap_high[:grade_cap_reason] == 'confirmed-high' &&
       cap_high[:confirmed_count] == 1 && cap_high[:potential_count] == 0 &&
       cap_high[:grade] == 'C',
       cap_high.inspect)

cap_critical = MS.vulnerability_summary([{ severity: 'critical', confidence: 'confirmed' }])
assert('confirmed_critical_grade_cap_c',
       cap_critical[:score] == 60.0 && cap_critical[:grade_cap] == 'C' &&
       cap_critical[:grade_cap_reason] == 'confirmed-critical' &&
       cap_critical[:grade] == 'C',
       cap_critical.inspect)

cap_both = MS.vulnerability_summary([
  { severity: 'critical', confidence: 'confirmed' },
  { severity: 'high', confidence: 'confirmed' }
])
assert('confirmed_critical_and_high_reason_lists_both',
       cap_both[:grade_cap] == 'C' && cap_both[:grade_cap_reason] == 'confirmed-critical/high' &&
       cap_both[:confirmed_count] == 2 && cap_both[:potential_count] == 0,
       cap_both.inspect)

no_cap_low = MS.vulnerability_summary([{ severity: 'low', confidence: 'confirmed' }])
assert('confirmed_low_no_grade_cap',
       no_cap_low[:score] == 96.0 && no_cap_low[:grade_cap].nil? &&
       no_cap_low[:grade_cap_reason].nil? && no_cap_low[:confirmed_count] == 1 &&
       no_cap_low[:potential_count] == 0 && no_cap_low[:grade] == 'A',
       no_cap_low.inspect)

no_cap_info = MS.vulnerability_summary([{ severity: 'info', confidence: 'confirmed' }])
assert('confirmed_info_no_grade_cap',
       no_cap_info[:score] == 99.0 && no_cap_info[:grade_cap].nil? &&
       no_cap_info[:grade_cap_reason].nil? && no_cap_info[:grade] == 'A',
       no_cap_info.inspect)

potential_high = MS.vulnerability_summary([{ severity: 'high', confidence: 'potential' }])
assert('potential_high_no_grade_cap',
       potential_high[:score] == 94.5 && potential_high[:grade_cap].nil? &&
       potential_high[:grade_cap_reason].nil? && potential_high[:confirmed_count] == 0 &&
       potential_high[:potential_count] == 1 && potential_high[:grade] == 'A',
       potential_high.inspect)

missing_conf = MS.vulnerability_summary([
  { severity: 'medium' },
  { severity: 'low', confidence: 'confirmed' }
])
assert('missing_confidence_counted_as_potential',
       missing_conf[:confirmed_count] == 1 && missing_conf[:potential_count] == 1,
       missing_conf.inspect)

worse_numeric = MS.vulnerability_summary([
  { severity: 'medium', confidence: 'confirmed' },
  { severity: 'critical', confidence: 'potential' },
  { severity: 'critical', confidence: 'potential' }
])
assert('grade_cap_does_not_improve_worse_numeric',
       worse_numeric[:score] == 70.0 && worse_numeric[:numeric_grade] == 'C' &&
       worse_numeric[:grade_cap] == 'B' && worse_numeric[:grade] == 'C',
       worse_numeric.inspect)

# Alt sınır: aşırı confirmed ceza skoru 0'ın altına düşürmez.
clamped = MS.vulnerability_summary(Array.new(4) { { severity: 'critical', confidence: 'confirmed' } })
assert('score_clamped_at_zero',
       clamped[:score] == 0.0 && clamped[:threat_score] == 100.0 && clamped[:grade] == 'F',
       clamped.inspect)

empty = MS.vulnerability_summary([])
assert('empty_findings_perfect_score',
       empty[:score] == 100.0 && empty[:threat_score] == 0.0 && empty[:grade] == 'A' &&
       empty[:confirmed_count] == 0 && empty[:potential_count] == 0,
       empty.inspect)

puts $fails.zero? ? "\nPASS monitor_score_test (#{$fails} fails)" : "\nFAIL monitor_score_test (#{$fails} fails)"
exit($fails.zero? ? 0 : 1)
