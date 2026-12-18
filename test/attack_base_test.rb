# encoding: UTF-8
# test/attack_base_test.rb
# Saldırı Tabanı (AttackBase) birim testleri.
# Ağa çıkılmaz; kapsam kontrolü enjekte edilir ve ağ gerektiren adımlar
# yalnızca ağ öncesi hata dönen girdilerle sınanır.
require 'json'
require_relative '../lib/network_analyzer/attack_base'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

AB = NetworkAnalyzer::AttackBase

ALLOW = ->(_target, _action) { true }
DENY = ->(_target, _action) { false }
BOOM = ->(_target, _action) { raise 'scope failure' }
HASH_OK = ->(_target, _action) { [true, { loaded: true }] }

# ── Status / katalog ────────────────────────────────────────────────
st = AB.status(default_target: '92.45.62.51', authorized_targets: ['92.45.62.51'])
assert('status_ok', st[:status] == 'ok' && st[:engine] == 'attack_base' &&
       st[:simulated] == false && st[:real_execution] == true && st[:consent_required] == true &&
       st[:safe_mode] == true && st[:non_destructive] == true && st[:scope_action] == 'vuln',
       st.slice(:status, :engine, :simulated).inspect)
assert('status_counts', st[:action_count] == 6 && AB::ACTIONS.length == 6 &&
       Array(st[:actions]).length == 6 && Array(st[:workflow]).length == 5,
       "actions=#{st[:action_count]} workflow=#{Array(st[:workflow]).length}")
assert('catalog_action_ids',
       st[:actions].map { |a| a[:id] }.sort ==
         %w[admin_surface_probe auth_boundary_probe http_methods_audit security_header_audit
            tls_configuration_audit xss_reflection_check])
assert('catalog_required_action', st[:actions].all? { |a| a[:required_action] == 'vuln' })
assert('catalog_mitre_and_notes', st[:actions].all? { |a| Array(a[:mitre]).any? && a[:safe_note].to_s.length > 10 &&
                                                      a[:false_positive_note].to_s.length > 10 })
assert('workflow_includes_tls_audit',
       st[:workflow].any? { |w| Array(w[:actions]).include?('tls_configuration_audit') })
assert('catalog_safety_blocks',
       st[:blocked_hosts].include?('metadata.google.internal') &&
       st[:blocked_ips].include?('169.254.169.254') && st[:blocked_ips].include?('100.100.100.200') &&
       st[:blocked_ips].include?('fd00:ec2::254'))
assert('status_forbidden_capabilities',
       %w[credential_bruteforce phishing session_theft malware persistence data_exfiltration
          destructive_actions real_exploit].all? { |c| st[:forbidden_capabilities].include?(c) })
assert('status_targets', st[:default_target] == '92.45.62.51' && st[:authorized_targets] == ['92.45.62.51'])
assert('status_note', st[:note].include?('consent=true') && st[:note].include?('AuthzScope vuln') &&
       st[:note].include?('sahte sonuç üretmez'))

pb = AB.playbook
assert('playbook_ok', pb[:status] == 'ok' && pb[:engine] == 'attack_base' &&
       pb[:simulated] == false && pb[:safe_mode] == true && pb[:non_destructive] == true &&
       Array(pb[:actions]).length == 6 && Array(pb[:workflow]).length == 5 &&
       pb[:note].include?('ağa çıkmaz'))

# ── Hedef doğrulama / engeller ─────────────────────────────────────
assert('valid_target_accepts_ip_and_host',
       AB.valid_target?('92.45.62.51') && AB.valid_target?('example.test') &&
       AB.valid_target?('127.0.0.1'))
assert('valid_target_rejects_bad',
       !AB.valid_target?('') && !AB.valid_target?("bad\ntarget") &&
       !AB.valid_target?('a' * 300) && !AB.valid_target?('http://example.test'))
assert('blocked_target_metadata',
       AB.blocked_target?('169.254.169.254') && AB.blocked_target?('100.100.100.200') &&
       AB.blocked_target?('fd00:ec2::254') && AB.blocked_target?('fe80::1') &&
       AB.blocked_target?('metadata.google.internal') &&
       AB.blocked_target?('::ffff:169.254.169.254') &&
       AB.blocked_target?('0.0.0.0') && AB.blocked_target?('::'))
assert('blocked_target_allows_normal',
       !AB.blocked_target?('92.45.62.51') && !AB.blocked_target?('127.0.0.1') &&
       !AB.blocked_target?('example.test'))

# ── Onay / kapsam / hata kapıları (ağ yok) ─────────────────────────
events = []
aud = ->(payload) { events << payload }

r = AB.run(action: 'http_methods_audit', target: '92.45.62.51', consent: false, authorized: false,
           scope_check: ALLOW, audit: aud)
assert('consent_required', r[:status] == 'denied' && r[:reason] == 'consent_required' &&
       r[:simulated] == false && r[:safe_mode] == true && r[:non_destructive] == true &&
       r[:real_execution] == false, r.inspect)
assert('denied_has_no_evidence_assessment',
       r[:confidence] == 'none' && r[:manual_verification_required] == true &&
       Array(r[:false_positive_notes]).any? &&
       r[:evidence_quality][:level] == 'none' && r[:evidence_quality][:basis] == 'no_response',
       r.slice(:confidence, :evidence_quality).inspect)
r = AB.run(action: 'http_methods_audit', target: '92.45.62.51', consent: true, authorized: false,
           scope_check: ALLOW, audit: aud)
assert('authorized_required', r[:reason] == 'consent_required')
r = AB.run(action: 'bogus', target: '92.45.62.51', consent: true, authorized: true,
           scope_check: ALLOW, audit: aud)
assert('unknown_action', r[:status] == 'error' && r[:reason] == 'unknown_action')
r = AB.run(action: 'http_methods_audit', target: "bad\ntarget", consent: true, authorized: true,
           scope_check: ALLOW, audit: aud)
assert('invalid_target', r[:status] == 'error' && r[:reason] == 'invalid_target')
r = AB.run(action: 'http_methods_audit', target: '169.254.169.254', consent: true, authorized: true,
           scope_check: ALLOW, audit: aud)
assert('blocked_target', r[:status] == 'denied' && r[:reason] == 'target_blocked')
r = AB.run(action: 'http_methods_audit', target: '92.45.62.51', consent: true, authorized: true,
           scope_check: DENY, audit: aud)
assert('scope_denied', r[:status] == 'denied' && r[:reason] == 'target_out_of_scope')
r = AB.run(action: 'http_methods_audit', target: '92.45.62.51', consent: 'true', authorized: 'evet',
           scope_check: BOOM, audit: aud)
assert('scope_fail_closed', r[:status] == 'denied' && r[:reason] == 'target_out_of_scope')
assert('audit_all_attempts',
       events.length == 7 &&
       events.all? { |e| e[:action] == 'attack_base_run' } &&
       events.map { |e| e[:result][:status] } == %w[denied denied error error denied denied denied],
       events.map { |e| [e[:action], e[:result][:status], e[:result][:reason]] }.inspect)

# Kapsam onaylı ama ağ öncesi hatalı girdi: gerçek execute çağrısı hata döner, ağa çıkılmaz.
events2 = []
r = AB.run(action: 'http_methods_audit', target: '92.45.62.51', consent: true, authorized: true,
           params: { 'scheme' => 'gopher' }, scope_check: HASH_OK, audit: ->(p) { events2 << p })
assert('invalid_scheme_auth_path',
       r[:status] == 'error' && r[:reason] == 'invalid_scheme' &&
       r[:engine] == 'attack_base' && r[:action] == 'http_methods_audit' &&
       r[:action_name].to_s.include?('HTTP') && r[:required_action] == 'vuln' &&
       Array(r[:mitre]).include?('T1595.002') && r[:scope_authorized] == true &&
       r[:consent_recorded] == true && r[:simulated] == false && r[:safe_mode] == true &&
       r[:non_destructive] == true && r[:real_execution] == false,
       r.slice(:status, :reason, :action).inspect)
assert('audit_completed_attempt',
       events2.length == 1 && events2[0][:target] == '92.45.62.51' &&
       events2[0][:result][:attack_action] == 'http_methods_audit' &&
       events2[0][:result][:status] == 'error' && events2[0][:result][:reason] == 'invalid_scheme',
       events2.inspect)

r = AB.run(action: 'security_header_audit', target: '92.45.62.51', consent: true, authorized: true,
           params: { 'scheme' => 'ftp' }, scope_check: ALLOW)
assert('security_header_invalid_scheme', r[:status] == 'error' && r[:reason] == 'invalid_scheme')
r = AB.run(action: 'auth_boundary_probe', target: '92.45.62.51', consent: true, authorized: true,
           params: { 'scheme' => 'ftp' }, scope_check: ALLOW)
assert('auth_boundary_invalid_scheme', r[:status] == 'error' && r[:reason] == 'invalid_scheme')
r = AB.run(action: 'xss_reflection_check', target: '92.45.62.51', consent: true, authorized: true,
           params: { 'scheme' => 'ftp' }, scope_check: ALLOW)
assert('xss_reflection_invalid_scheme', r[:status] == 'error' && r[:reason] == 'invalid_scheme')
r = AB.run(action: 'auth_boundary_probe', target: '169.254.169.254', consent: true, authorized: true,
           scope_check: ALLOW)
assert('tls_gate_metadata_blocked_style',
       r[:status] == 'denied' && r[:reason] == 'target_blocked' && r[:confidence] == 'none' &&
       r[:real_execution] == false, r.slice(:status, :reason).inspect)

# TLS yapılandırma denetimi kanıt değerlendirmesi (ağsız, gerçek yanıt özeti üzerinden)
tls_eq = AB.send(:evidence_assessment, 'tls_configuration_audit', 'example.test',
                 { protocol: 'TLSv1.3', findings: [{ id: :chain_not_verified, severity: 'info' }] })
assert('tls_audit_evidence_assessment',
       tls_eq[:confidence] == 'medium' && tls_eq[:manual_verification_required] == true &&
       Array(tls_eq[:false_positive_notes]).any? { |n| n.include?('zinciri') } &&
       tls_eq[:evidence_quality][:basis] == 'tls_handshake_cert' &&
       Array(tls_eq[:evidence_quality][:limitations]).any?,
       tls_eq.inspect)
tls_weak = AB.send(:evidence_assessment, 'tls_configuration_audit', 'example.test',
                   { protocol: 'TLSv1', findings: [{ id: :weak_protocol, severity: 'high' }] })
assert('tls_audit_weak_protocol_high_confidence',
       tls_weak[:confidence] == 'high' && tls_weak[:evidence_quality][:level] == 'high' &&
       tls_weak[:manual_verification_required] == true, tls_weak[:confidence])
assert('tls_audit_ip_literal_helper',
       AB.send(:ip_literal?, '92.45.62.51') && !AB.send(:ip_literal?, 'example.test'))

# ── Hata metinleri UTF-8'e güvenli dönüştürülmeli (Windows yerel kod sayfası) ──
bad_msg = "bağlantı zaman aşımı: \xE7\xF0".dup.force_encoding('IBM857')
bad_err = AB.send(:error, 'http_request_failed', bad_msg, '92.45.62.51')
assert('error_detail_utf8_safe',
       bad_err[:detail].encoding == Encoding::UTF_8 && bad_err[:detail].valid_encoding? &&
       bad_err[:error].valid_encoding? && (JSON.generate(bad_err) rescue nil) != nil,
       bad_err[:detail].inspect)

# ── Yasaklı yetenekler ve yıkıcı adım yokluğu ──────────────────────
banned = %w[exploit brute_force credential_harvest credential_stuffing phishing session_theft
            cookie_theft malware persistence exfiltrate exfiltration destructive dos flood]
assert('no_banned_actions', banned.none? { |a| AB::ACTIONS.key?(a) })
assert('public_action_fields_safe',
       %w[admin_surface_probe http_methods_audit security_header_audit auth_boundary_probe
          xss_reflection_check tls_configuration_audit].all? do |id|
         a = AB::ACTIONS[id]
         a[:safe_note].to_s.match?(/yok|değil|yapılmaz|denenmez|gönderilmez|saklanmaz|çalıştırılmaz/i)
       end)
assert('no_forbidden_methods',
       %i[exploit brute_force credential_stuffing phishing session_theft exfiltrate write_file
          install_persistence].none? { |m| AB.respond_to?(m) })

puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
