# encoding: UTF-8
# test/recon_base_test.rb
# Bilgi Toplama Tabanı (ReconBase) birim testleri.
# Ağa çıkılmaz; kapsam kontrolü enjekte edilir ve ağ gerektiren adımlar
# yalnızca ağ öncesi hata dönen girdilerle sınanır.
require 'json'
require_relative '../lib/network_analyzer/recon_base'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

RB = NetworkAnalyzer::ReconBase

ALLOW = ->(_target, _action) { true }
DENY = ->(_target, _action) { false }
BOOM = ->(_target, _action) { raise 'scope failure' }
HASH_OK = ->(_target, _action) { [true, { loaded: true }] }

# ── Status / katalog ────────────────────────────────────────────────
st = RB.status(default_target: '92.45.62.51', authorized_targets: ['92.45.62.51'])
assert('status_ok', st[:status] == 'ok' && st[:engine] == 'recon_base' &&
       st[:simulated] == false && st[:real_execution] == true &&
       st[:consent_required] == true && st[:safe_mode] == true &&
       st[:non_destructive] == true && st[:scope_action] == 'scan',
       st.slice(:status, :engine, :simulated).inspect)
assert('status_counts', st[:action_count] == 6 && RB::ACTIONS.length == 6 &&
       Array(st[:actions]).length == 6 && Array(st[:workflow]).length == 5,
       "actions=#{st[:action_count]} workflow=#{Array(st[:workflow]).length}")
assert('catalog_action_ids',
       st[:actions].map { |a| a[:id] }.sort == %w[dns_records email_hygiene http_fingerprint port_discovery service_banner tls_fingerprint])
assert('catalog_required_action', st[:actions].all? { |a| a[:required_action] == 'scan' })
assert('catalog_mitre_and_notes', st[:actions].all? { |a| Array(a[:mitre]).any? && a[:safe_note].to_s.length > 10 &&
                                                      a[:false_positive_note].to_s.length > 10 })
assert('workflow_includes_email_hygiene',
       st[:workflow].any? { |w| Array(w[:actions]).include?('email_hygiene') })
assert('catalog_safety_blocks',
       st[:blocked_hosts].include?('metadata.google.internal') &&
       st[:blocked_ips].include?('169.254.169.254') && st[:blocked_ips].include?('100.100.100.200') &&
       st[:blocked_ips].include?('fd00:ec2::254') &&
       st[:forbidden_capabilities].include?('exploit') &&
       st[:forbidden_capabilities].include?('credential_attempts'))
assert('status_targets', st[:default_target] == '92.45.62.51' && st[:authorized_targets] == ['92.45.62.51'])
assert('status_note', st[:note].include?('consent=true') && st[:note].include?('AuthzScope scan') &&
       st[:note].include?('sahte sonuç üretmez'))

pb = RB.playbook
assert('playbook_ok', pb[:status] == 'ok' && pb[:engine] == 'recon_base' &&
       pb[:simulated] == false && Array(pb[:actions]).length == 6 &&
       Array(pb[:workflow]).length == 5 && pb[:note].include?('ağa çıkmaz'))

# ── Hedef doğrulama / engeller ─────────────────────────────────────
assert('valid_target_accepts_ip_and_host',
       RB.valid_target?('92.45.62.51') && RB.valid_target?('example.test') &&
       RB.valid_target?('127.0.0.1'))
assert('valid_target_rejects_bad',
       !RB.valid_target?('') && !RB.valid_target?("bad\ntarget") &&
       !RB.valid_target?('a' * 300) && !RB.valid_target?('http://example.test'))
assert('blocked_target_metadata',
       RB.blocked_target?('169.254.169.254') && RB.blocked_target?('100.100.100.200') &&
       RB.blocked_target?('fd00:ec2::254') && RB.blocked_target?('fe80::1') &&
       RB.blocked_target?('metadata.google.internal') &&
       RB.blocked_target?('::ffff:169.254.169.254') &&
       RB.blocked_target?('0.0.0.0') && RB.blocked_target?('::'))
assert('blocked_target_allows_normal',
       !RB.blocked_target?('92.45.62.51') && !RB.blocked_target?('127.0.0.1') &&
       !RB.blocked_target?('example.test'))

# ── Onay / kapsam / hata kapıları (ağ yok) ─────────────────────────
events = []
aud = ->(payload) { events << payload }

r = RB.run(action: 'port_discovery', target: '92.45.62.51', consent: false, authorized: false,
           scope_check: ALLOW, audit: aud)
assert('consent_required', r[:status] == 'denied' && r[:reason] == 'consent_required' &&
       r[:simulated] == false && r[:real_execution] == false, r.inspect)
assert('denied_has_no_evidence_assessment',
       r[:confidence] == 'none' && r[:manual_verification_required] == true &&
       Array(r[:false_positive_notes]).any? &&
       r[:evidence_quality][:level] == 'none' && r[:evidence_quality][:basis] == 'no_response',
       r.slice(:confidence, :evidence_quality).inspect)
r = RB.run(action: 'port_discovery', target: '92.45.62.51', consent: true, authorized: false,
           scope_check: ALLOW, audit: aud)
assert('authorized_required', r[:reason] == 'consent_required')
r = RB.run(action: 'bogus', target: '92.45.62.51', consent: true, authorized: true,
           scope_check: ALLOW, audit: aud)
assert('unknown_action', r[:status] == 'error' && r[:reason] == 'unknown_action')
r = RB.run(action: 'port_discovery', target: "bad\ntarget", consent: true, authorized: true,
           scope_check: ALLOW, audit: aud)
assert('invalid_target', r[:status] == 'error' && r[:reason] == 'invalid_target')
r = RB.run(action: 'port_discovery', target: '169.254.169.254', consent: true, authorized: true,
           scope_check: ALLOW, audit: aud)
assert('blocked_target', r[:status] == 'denied' && r[:reason] == 'target_blocked')
r = RB.run(action: 'port_discovery', target: '92.45.62.51', consent: true, authorized: true,
           scope_check: DENY, audit: aud)
assert('scope_denied', r[:status] == 'denied' && r[:reason] == 'target_out_of_scope')
r = RB.run(action: 'port_discovery', target: '92.45.62.51', consent: 'true', authorized: 'evet',
           scope_check: BOOM, audit: aud)
assert('scope_fail_closed', r[:status] == 'denied' && r[:reason] == 'target_out_of_scope')
assert('audit_all_attempts',
       events.length == 7 &&
       events.all? { |e| e[:action] == 'recon_base_run' } &&
       events.map { |e| e[:result][:status] } == %w[denied denied error error denied denied denied],
       events.map { |e| [e[:action], e[:result][:status], e[:result][:reason]] }.inspect)

# Kapsam onaylı ama ağ öncesi hatalı girdi: gerçek execute çağrısı hata döner, ağa çıkılmaz.
events2 = []
r = RB.run(action: 'port_discovery', target: '92.45.62.51', consent: true, authorized: true,
           params: { 'ports' => 'not-a-port' }, scope_check: HASH_OK, audit: ->(p) { events2 << p })
assert('invalid_ports_auth_path',
       r[:status] == 'error' && r[:reason] == 'invalid_ports' &&
       r[:engine] == 'recon_base' && r[:action] == 'port_discovery' &&
       r[:action_name].to_s.include?('Port') && r[:required_action] == 'scan' &&
       Array(r[:mitre]).include?('T1046') && r[:scope_authorized] == true &&
       r[:consent_recorded] == true && r[:simulated] == false && r[:real_execution] == false,
       r.slice(:status, :reason, :action).inspect)
assert('audit_completed_attempt',
       events2.length == 1 && events2[0][:target] == '92.45.62.51' &&
       events2[0][:result][:recon_action] == 'port_discovery' &&
       events2[0][:result][:status] == 'error' && events2[0][:result][:reason] == 'invalid_ports',
       events2.inspect)

# Adım bazlı ağ öncesi doğrulama hataları
r = RB.run(action: 'http_fingerprint', target: '92.45.62.51', consent: true, authorized: true,
           params: { 'scheme' => 'gopher' }, scope_check: ALLOW)
assert('invalid_scheme', r[:status] == 'error' && r[:reason] == 'invalid_scheme')
r = RB.run(action: 'service_banner', target: '92.45.62.51', consent: true, authorized: true,
           params: { 'ports' => '99999-100000' }, scope_check: ALLOW)
assert('invalid_banner_ports', r[:status] == 'error' && r[:reason] == 'invalid_ports')
r = RB.run(action: 'email_hygiene', target: '92.45.62.51', consent: true, authorized: true,
           scope_check: ALLOW)
assert('email_hygiene_ip_rejected', r[:status] == 'error' && r[:reason] == 'domain_required' &&
       r[:confidence] == 'none' && r[:real_execution] == false, r.slice(:status, :reason).inspect)

# Kanıt kalitesi / yanlış pozitif ayrımı: tamamlanan gerçek yanıtların özeti
eq = RB.send(:evidence_assessment, 'email_hygiene', 'example.test',
              { query_errors: {}, dns_complete: true, summary: { high: 1, medium: 0, low: 1, info: 0 },
                dkim: { selectors_found: [] } })
assert('email_hygiene_evidence_assessment',
       eq[:confidence] == 'medium' && eq[:manual_verification_required] == true &&
       Array(eq[:false_positive_notes]).any? { |n| n.include?('DKIM') } &&
       eq[:evidence_quality][:basis] == 'dns_txt_answers' &&
       Array(eq[:evidence_quality][:limitations]).any?, eq.inspect)
eq2 = RB.send(:evidence_assessment, 'email_hygiene', 'example.test',
               { query_errors: { dmarc_txt: 'timeout' }, dns_complete: false, summary: { high: 0 },
                 dkim: { selectors_found: [] } })
assert('email_hygiene_partial_dns_low_confidence',
       eq2[:confidence] == 'low' && eq2[:evidence_quality][:level] == 'low' &&
       eq2[:manual_verification_required] == true, eq2[:confidence])
eq3 = RB.send(:evidence_assessment, 'port_discovery', '92.45.62.51',
               { scanned_ports: 10, filtered_count: 8, open_count: 0 })
assert('port_discovery_filtered_low_confidence',
       eq3[:confidence] == 'low' && eq3[:manual_verification_required] == true &&
       eq3[:evidence_quality][:basis] == 'tcp_connect_results', eq3[:confidence])

# ── Hata metinleri UTF-8'e güvenli dönüştürülmeli (Windows yerel kod sayfası) ──
bad_msg = "bağlantı zaman aşımı: \xE7\xF0".dup.force_encoding('IBM857')
bad_err = RB.send(:error, 'http_request_failed', bad_msg, '92.45.62.51')
assert('error_detail_utf8_safe',
       bad_err[:detail].encoding == Encoding::UTF_8 && bad_err[:detail].valid_encoding? &&
       bad_err[:error].valid_encoding? && (JSON.generate(bad_err) rescue nil) != nil,
       bad_err[:detail].inspect)

# ── Taban modül yasaklı yetenek içermemeli ────────────────────────
forbidden_methods = %i[exploit brute_force credential_attempts phishing session_theft exfiltrate write_file]
assert('no_forbidden_methods', forbidden_methods.none? { |m| RB.respond_to?(m) })

puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
