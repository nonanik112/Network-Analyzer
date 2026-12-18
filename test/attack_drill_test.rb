# encoding: UTF-8
# test/attack_drill_test.rb
# AttackDrill (sentetik saldırı zinciri tatbikatı) birim testleri.
# Ağa çıkılmaz; kapsam kontrolü enjekte edilir. Hiçbir gerçek saldırı yapılmaz.
require 'json'
require_relative '../lib/network_analyzer/attack_drill'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

AD = NetworkAnalyzer::AttackDrill
AD.reset!

ALLOW = ->(_target) { true }
DENY = ->(_target) { false }
BOOM = ->(_target) { raise 'scope failure' }

# ── Status / katalog ────────────────────────────────────────────────
st = AD.status(default_target: '92.45.62.51', authorized_targets: ['92.45.62.51'])
assert('status_ok', st[:status] == 'ok' && st[:simulated] == true && st[:synthetic] == true &&
       st[:defensive_only] == true && st[:no_real_attack] == true && st[:not_evidence] == true &&
       st[:consent_required] == true, st.slice(:status, :scenario_count).inspect)
assert('status_counts', st[:scenario_count] == 6 && st[:control_count] == 20 &&
       Array(st[:scenarios]).length == 6 && Array(st[:controls]).length == 20 &&
       st[:mitre_technique_count] == 18 && Array(st[:mitre_techniques]).length == 18,
       "sc=#{st[:scenario_count]} ctrl=#{st[:control_count]} mitre=#{st[:mitre_technique_count]}")
assert('status_targets', st[:default_target] == '92.45.62.51' &&
       st[:authorized_targets] == ['92.45.62.51'])
assert('catalog_all_vectors', %w[all aitm_cookie mfa_fatigue sim_swap helpdesk_takeover oauth_persistence].all? { |id| AD::SCENARIOS.key?(id) } &&
       st[:scenarios].map { |s| s[:id] }.sort == %w[aitm_cookie all helpdesk_takeover mfa_fatigue oauth_persistence sim_swap])
titles = st[:scenarios].map { |s| s[:title] }.join(' | ')
assert('catalog_vector_titles', titles.include?('AiTM') && titles.include?('MFA') &&
       titles.include?('SIM') && titles.include?('Karma') &&
       titles.include?('Yardım Masası') && titles.include?('OAuth'), titles)
assert('catalog_mitre_details_and_sigma_rules',
       st[:mitre_techniques].all? { |t| t[:name].to_s.length > 0 && t[:tactic].to_s.length > 0 &&
                                    t[:detection_hint].to_s.length > 0 && t[:sigma_rules].is_a?(Array) } &&
       st[:mitre_techniques].count { |t| Array(t[:sigma_rules]).any? } >= 5 &&
       st[:mitre_techniques].flat_map { |t| Array(t[:sigma_rules]) }.uniq.all? do |f|
         File.file?(File.join(File.expand_path('..', __dir__), 'config', 'sigma_rules', f))
       end,
       st[:mitre_techniques].first.inspect)
assert('catalog_controls_include_key', %w[fido2_passkeys session_binding repo_hardware_key
                                          dlp_egress sim_pin helpdesk_identity_verification]
       .all? { |k| AD::CONTROLS.key?(k) })
assert('catalog_safety_note', st[:safety_note].include?('sentetik') &&
       st[:safety_note].include?('gerçek bulgu') && st[:safety_note].include?('kanıt havuzuna eklenmez'))

# Tüm senaryo adımlarındaki kontrol referansları katalogda olmalı.
bad_refs = []
AD::SCENARIOS.each do |sid, scen|
  scen[:steps].each do |step|
    step[:choices].each do |ch|
      (Array(ch[:blocked_by]) + Array(ch[:detected_by]) + Array(ch[:controls])).each do |cid|
        bad_refs << "#{sid}/#{step[:id]}/#{ch[:id]}/#{cid}" unless AD::CONTROLS.key?(cid)
      end
    end
  end
end
assert('all_control_refs_valid', bad_refs.empty?, bad_refs.inspect)

# ── Onay ve kapsam kapıları ────────────────────────────────────────
before = AD.list_runs[:total]
r = AD.start(scenario: 'all', target: '92.45.62.51', consent: false, authorized: false, scope_check: ALLOW)
assert('start_consent_required', r[:status] == 'denied' && r[:reason] == 'consent_required' &&
       r[:simulated] == true && r[:synthetic] == true && r[:not_evidence] == true, r.inspect)
r = AD.start(scenario: 'all', target: '92.45.62.51', consent: true, authorized: false, scope_check: ALLOW)
assert('start_authorized_required', r[:reason] == 'consent_required')
r = AD.start(scenario: 'all', target: '92.45.62.51', consent: 'true', authorized: 'evet', scope_check: DENY)
assert('start_scope_denied', r[:status] == 'denied' && r[:reason] == 'target_out_of_scope' &&
       r[:target] == '92.45.62.51', r.inspect)
r = AD.start(scenario: 'all', target: '92.45.62.51', consent: true, authorized: true, scope_check: BOOM)
assert('start_scope_fail_closed', r[:status] == 'denied' && r[:reason] == 'target_out_of_scope')
r = AD.start(scenario: 'all', target: "bad\ntarget", consent: true, authorized: true, scope_check: ALLOW)
assert('start_invalid_target', r[:status] == 'error' && r[:reason] == 'invalid_target')
r = AD.start(scenario: 'bogus', target: '92.45.62.51', consent: true, authorized: true, scope_check: ALLOW)
assert('start_invalid_scenario', r[:status] == 'error' && r[:reason] == 'invalid_scenario')
assert('denied_starts_not_stored', AD.list_runs[:total] == before, "before=#{before} after=#{AD.list_runs[:total]}")

# ── Başlatma ve ilk adım ───────────────────────────────────────────
run = AD.start(scenario: 'all', target: nil, consent: true, authorized: true, controls: {}, scope_check: ALLOW)
rid = run[:id]
assert('start_ok',
       run[:status] == 'in_progress' && rid.to_s.start_with?('dr_') &&
       run[:scenario] == 'all' && run[:scenario_title].include?('Karma') &&
       run[:target] == '92.45.62.51' && run[:steps_total] == 6 &&
       run[:simulated] == true && run[:synthetic] == true && run[:not_evidence] == true &&
       run[:no_real_attack] == true && run[:defensive_only] == true &&
       run[:consent_recorded] == true && run[:scope_authorized] == true &&
       run[:controls].length == 20 && run[:controls].values.all? { |v| v == false },
       run.slice(:status, :scenario, :target, :steps_total).inspect)
assert('start_first_step_public',
       run[:next_step][:id] == 's1' && run[:next_step][:choices].length == 2 &&
       run[:next_step][:choices].all? { |c| c.keys.sort == %i[detail id label] } &&
       run[:results].empty? && run[:risk_score].nil? && run[:chain_outcome].nil?,
       run[:next_step][:choices].map { |c| c.keys }.inspect)
assert('start_run_stored', AD.list_runs[:total] == before + 1)

# Kontrol girişi: bilinmeyen anahtarlar yok sayılır; string truthy değerler kabul edilir.
r2 = AD.start(scenario: 'aitm_cookie', target: '92.45.62.51', consent: true, authorized: true,
              controls: { 'email_gateway' => 'evet', 'unknown_control' => true, fido2_passkeys: 1 }, scope_check: ALLOW)
assert('controls_sanitized', r2[:controls].keys.sort == AD::CONTROLS.keys.sort &&
       r2[:controls]['email_gateway'] == true && r2[:controls]['fido2_passkeys'] == true &&
       !r2[:controls].key?('unknown_control') &&
       r2[:controls]['sim_pin'] == false, r2[:controls].slice('email_gateway', 'fido2_passkeys').inspect)

# ── Adım cevap kapıları ────────────────────────────────────────────
r = AD.answer(run_id: rid, choice: 'email_lure', consent: false, authorized: false)
assert('answer_consent_required', r[:reason] == 'consent_required')
r = AD.answer(run_id: 'dr_missing', choice: 'email_lure', consent: true, authorized: true)
assert('answer_run_not_found', r[:status] == 'error' && r[:reason] == 'run_not_found')
r = AD.answer(run_id: rid, step_id: 's2', choice: 'email_lure', consent: true, authorized: true)
assert('answer_step_mismatch', r[:reason] == 'step_mismatch' && r[:expected] == 's1' && r[:given] == 's2')
r = AD.answer(run_id: rid, choice: '', consent: true, authorized: true)
assert('answer_choice_required', r[:reason] == 'choice_required')
r = AD.answer(run_id: rid, step_id: 's1', choice: 'nope', consent: true, authorized: true)
assert('answer_invalid_choice', r[:reason] == 'invalid_choice')

# ── Kontrol yok: zincir tamamlanır, tespit edilmez ─────────────────
choices = %w[email_lure aitm_session push_fatigue cookie_replay repo_access exfil_demo]
expected_steps = %w[s1 s2 s3 s4 s5 s6]
choices.each_with_index do |ch, i|
  cur = AD.get_run(rid)
  assert("next_step_#{expected_steps[i]}", cur[:status] == 'in_progress' &&
         cur[:next_step][:id] == expected_steps[i],
         "expected=#{expected_steps[i]} got=#{cur[:next_step]&.[](:id)}")
  res = AD.answer(run_id: rid, step_id: expected_steps[i], choice: ch, consent: true, authorized: true)
  last = res[:results].last
  assert("step_#{expected_steps[i]}_succeeds", last[:outcome] == 'succeeded' &&
         last[:blocked] == false && last[:detected] == false && last[:synthetic] == true &&
         last[:not_evidence] == true && last[:synthetic_observation].include?('Sentetik gözlem') &&
         last[:missing_controls].any?, last.slice(:step_id, :outcome).inspect)
  if i == choices.length - 1
    assert('final_run_completed',
           res[:status] == 'completed' && res[:chain_outcome] == 'succeeded_undetected' &&
           res[:risk_score] == 100 && res[:risk_level] == 'critical' && res[:risk_grade] == 'F' &&
           res[:next_step].nil? && res[:current_step_id].nil? && res[:completed_at].is_a?(String) &&
           res[:results].length == 6 && res[:detected_any] == false && res[:blocked_any] == false,
           res.slice(:status, :chain_outcome, :risk_score, :risk_level).inspect)
  end
end
done = AD.get_run(rid)
plan_ids = done[:action_plan].map { |a| a[:control_id] }
assert('action_plan_priority_and_content',
       plan_ids.include?('fido2_passkeys') && plan_ids.include?('repo_hardware_key') &&
       plan_ids.include?('dlp_egress') && done[:missing_controls].include?('session_binding') &&
       done[:action_plan].first[:priority] == 'critical' &&
       done[:action_plan].first[:verification].to_s.length > 10,
       plan_ids.inspect)
r = AD.answer(run_id: rid, choice: 'exfil_demo', consent: true, authorized: true)
assert('answer_completed_run_rejected', r[:status] == 'error' && r[:reason] == 'run_completed')

# ── Rapor (JSON / HTML) ────────────────────────────────────────────
rep = AD.report(rid, format: 'json')
assert('report_json',
       rep[:status] == 'completed' && rep[:format] == 'json' &&
       rep[:simulated] == true && rep[:synthetic] == true && rep[:not_evidence] == true &&
       rep[:run][:id] == rid && rep[:safety_note].include?('sentetik'), rep.slice(:status, :format).inspect)
html = AD.report(rid, format: 'html')
assert('report_html',
       html[:status] == 'completed' && html[:format] == 'html' &&
       html[:html].include?('Sentetik Saldırı Zinciri Tatbikat Raporu') &&
       html[:html].include?('Uyarı:') && html[:html].include?('kanıt havuzuna eklenmez') &&
       html[:html].include?('Öncelikli Aksiyon Planı') && html[:html].include?('GEÇTİ') &&
       html[:html].include?('FIDO2 / Passkey') && html[:html].include?('MITRE ATT&CK') &&
       html[:html].include?('Tespit Önceliği') && html[:filename] == "tatbikat-#{rid}.html",
       html[:filename].to_s)
assert('run_mitre_mapping_and_detection_priority',
       done[:mitre_mapping].is_a?(Array) && !done[:mitre_mapping].empty? &&
       done[:mitre_mapping].all? { |m| m[:synthetic] == true && m[:not_evidence] == true &&
                                    %w[uncovered detected_not_blocked blocked not_exercised].include?(m[:coverage_status]) } &&
       done[:mitre_summary][:technique_count] == done[:mitre_mapping].length &&
       done[:mitre_summary][:synthetic] == true &&
       done[:mitre_summary][:uncovered_techniques].length == done[:mitre_mapping].length &&
       done[:detection_priority].is_a?(Array) && !done[:detection_priority].empty? &&
       done[:detection_priority].all? { |p| p[:synthetic] == true && p[:not_evidence] == true &&
                                          %w[rule_available manual_detection_required].include?(p[:sigma_status]) &&
                                          p[:rationale].to_s.length > 10 } &&
       done[:detection_priority].map { |p| p[:rank] } == (1..done[:detection_priority].length).to_a,
       done[:mitre_summary].inspect)
assert('report_invalid_format', AD.report(rid, format: 'pdf')[:reason] == 'invalid_format')
assert('report_missing_run', AD.report('dr_yok', format: 'json')[:reason] == 'run_not_found')

# ── Kontrol profili: zincir ilk adımda engellenir ──────────────────
blocked_run = AD.start(scenario: 'all', target: '92.45.62.51', consent: true, authorized: true,
                       controls: { 'email_gateway' => true }, scope_check: ALLOW)
brid = blocked_run[:id]
res = AD.answer(run_id: brid, step_id: 's1', choice: 'email_lure', consent: true, authorized: true)
last = res[:results].last
assert('blocked_step_outcome',
       last[:outcome] == 'blocked' && last[:blocked] == true && last[:detected] == false &&
       last[:blocked_by_controls] == ['email_gateway'] &&
       last[:present_controls].include?('email_gateway') &&
       !last[:missing_controls].include?('email_gateway') &&
       last[:missing_controls].include?('dmarc') &&
       last[:synthetic_observation].include?('engellendi'), last.slice(:outcome, :blocked_by_controls).inspect)
assert('blocked_run_completed',
       res[:status] == 'completed' && res[:chain_outcome] == 'blocked' && res[:stopped_at] == 's1' &&
       res[:results].length == 1 && res[:risk_score] == 0 && res[:risk_level] == 'minimal' &&
       res[:risk_grade] == 'A' && res[:blocking_controls] == ['email_gateway'] &&
       res[:action_plan].map { |a| a[:control_id] }.sort == %w[dmarc user_training],
       res.slice(:status, :chain_outcome, :risk_score, :action_plan).inspect)
bhtml = AD.report(brid, format: 'html')[:html]
assert('blocked_report_content',
       bhtml.include?('ENGELENDİ') && bhtml.include?('Zincir engellendi') &&
       bhtml.include?('FIDO2 / Passkey') == false || bhtml.include?('E-posta güvenlik ağ geçidi'),
       bhtml[0, 120])

# ── Tespit var, engelleme yok ──────────────────────────────────────
det_run = AD.start(scenario: 'aitm_cookie', target: '92.45.62.51', consent: true, authorized: true,
                   controls: { 'user_training' => true }, scope_check: ALLOW)
drid = det_run[:id]
res = AD.answer(run_id: drid, step_id: 's1', choice: 'email_link', consent: true, authorized: true)
last = res[:results].last
assert('detected_step_outcome',
       last[:outcome] == 'detected' && last[:blocked] == false && last[:detected] == true &&
       last[:detected_by_controls] == ['user_training'] &&
       last[:synthetic_observation].include?('tespit edildi'), last.slice(:outcome, :detected_by_controls).inspect)
assert('detected_continues',
       res[:status] == 'in_progress' && res[:next_step][:id] == 's2' &&
       res[:detected_any] == true && res[:blocked_any] == false &&
       res[:risk_score] == 10 &&
       res[:action_plan].map { |a| a[:control_id] }.sort == %w[dmarc email_gateway],
       res.slice(:status, :next_step, :risk_score).inspect)

# ── Vektör senaryoları ─────────────────────────────────────────────
def blocked_first(scenario, controls)
  r = AD.start(scenario: scenario, target: '92.45.62.51', consent: true, authorized: true,
               controls: controls, scope_check: ALLOW)
  step = AD::SCENARIOS[scenario][:steps].first
  ch = step[:choices].first
  res = AD.answer(run_id: r[:id], step_id: step[:id], choice: ch[:id], consent: true, authorized: true)
  [r, res]
end

_, r = blocked_first('mfa_fatigue', { 'fido2_passkeys' => true })
assert('scenario_mfa_fatigue_blocked', r[:status] == 'completed' &&
       r[:chain_outcome] == 'blocked' && r[:results].last[:blocked_by_controls].include?('fido2_passkeys'),
       r.slice(:chain_outcome, :stopped_at).inspect)

_, r = blocked_first('sim_swap', { 'sim_pin' => true })
assert('scenario_sim_swap_blocked', r[:status] == 'completed' &&
       r[:chain_outcome] == 'blocked' && r[:results].last[:blocked_by_controls].include?('sim_pin'),
       r.slice(:chain_outcome, :stopped_at).inspect)

_, r = blocked_first('aitm_cookie', { 'email_gateway' => true })
assert('scenario_aitm_blocked', r[:status] == 'completed' &&
       r[:chain_outcome] == 'blocked' && r[:results].last[:blocked_by_controls].include?('email_gateway'),
       r.slice(:chain_outcome, :stopped_at).inspect)

# Push yorgunluğu number matching ile engellenir (FIDO2 olmadan).
pf = AD.start(scenario: 'mfa_fatigue', target: '92.45.62.51', consent: true, authorized: true,
              controls: { 'number_matching' => true }, scope_check: ALLOW)
AD.answer(run_id: pf[:id], step_id: 's1', choice: 'password_phish', consent: true, authorized: true)
# s1 engellenmez (fido2/email_gateway yok), detected? user_training yok => succeeded
res = AD.answer(run_id: pf[:id], step_id: 's2', choice: 'push_bombing', consent: true, authorized: true)
assert('push_fatigue_blocked_by_number_matching',
       res[:results].last[:outcome] == 'blocked' &&
       res[:results].last[:blocked_by_controls] == ['number_matching'] &&
       res[:chain_outcome] == 'blocked' && res[:stopped_at] == 's2',
       res.slice(:chain_outcome, :stopped_at).inspect)

# Yardım masası kontrolü.
hd = AD.start(scenario: 'mfa_fatigue', target: '92.45.62.51', consent: true, authorized: true,
              controls: { 'helpdesk_identity_verification' => true }, scope_check: ALLOW)
AD.answer(run_id: hd[:id], step_id: 's1', choice: 'password_phish', consent: true, authorized: true)
res = AD.answer(run_id: hd[:id], step_id: 's2', choice: 'helpdesk_social', consent: true, authorized: true)
assert('helpdesk_blocked', res[:results].last[:outcome] == 'blocked' &&
       res[:results].last[:blocked_by_controls] == ['helpdesk_identity_verification'])

_, r = blocked_first('helpdesk_takeover', { 'helpdesk_identity_verification' => true })
assert('scenario_helpdesk_takeover_blocked', r[:status] == 'completed' &&
       r[:chain_outcome] == 'blocked' && r[:results].last[:blocked_by_controls].include?('helpdesk_identity_verification') &&
       r[:mitre_mapping].any? { |m| m[:coverage_status] == 'blocked' },
       r.slice(:chain_outcome, :stopped_at).inspect)

_, r = blocked_first('oauth_persistence', { 'oauth_restriction' => true })
assert('scenario_oauth_persistence_blocked', r[:status] == 'completed' &&
       r[:chain_outcome] == 'blocked' && r[:results].last[:blocked_by_controls].include?('oauth_restriction') &&
       r[:detection_priority].first[:coverage_status] == 'blocked',
       r.slice(:chain_outcome, :stopped_at).inspect)

op = AD.start(scenario: 'oauth_persistence', target: '92.45.62.51', consent: true, authorized: true,
              controls: {}, scope_check: ALLOW)
op_steps = %w[consent_phishing token_data_access refresh_token_use oauth_exfil]
op[:steps_total] == 4 or raise 'oauth_persistence adım sayısı 4 olmalı'
op_steps.each_with_index do |ch, i|
  cur = AD.get_run(op[:id])
  res = AD.answer(run_id: op[:id], step_id: cur[:next_step][:id], choice: ch, consent: true, authorized: true)
  if i == op_steps.length - 1
    assert('scenario_oauth_persistence_completes_with_mitre',
           res[:status] == 'completed' && res[:chain_outcome] == 'succeeded_undetected' &&
           res[:mitre_mapping].map { |m| m[:id] }.include?('T1528') &&
           res[:mitre_mapping].all? { |m| m[:coverage_status] == 'uncovered' } &&
           res[:mitre_summary][:sigma_rule_count] >= 2 &&
           res[:detection_priority].length == res[:mitre_mapping].length,
           res[:mitre_summary].slice(:technique_count, :sigma_rule_count).inspect)
  end
end

# ── Audit callback ─────────────────────────────────────────────────
events = []
aud = ->(p) { events << p }
ar = AD.start(scenario: 'all', target: '92.45.62.51', consent: true, authorized: true,
              controls: { 'email_gateway' => true }, scope_check: ALLOW, audit: aud)
AD.answer(run_id: ar[:id], choice: 'email_lure', consent: true, authorized: true, audit: aud)
assert('audit_called',
       events.length == 2 && events[0][:action] == 'attack_drill_started' &&
       events[0][:target] == '92.45.62.51' && events[0][:result][:synthetic] == true &&
       events[1][:action] == 'attack_drill_step' &&
       events[1][:result][:step_id] == 's1' && events[1][:result][:outcome] == 'blocked',
       events.map { |e| e[:action] }.inspect)

# ── Listeleme ──────────────────────────────────────────────────────
list = AD.list_runs
assert('list_runs', list[:status] == 'completed' && list[:total] >= 5 &&
       list[:simulated] == true && list[:not_evidence] == true &&
       list[:runs].all? { |x| x[:simulated] == true && x[:synthetic] == true } &&
       list[:runs].any? { |x| x[:id] == rid && x[:risk_score] == 100 },
       "total=#{list[:total]}")

# ── Reset ──────────────────────────────────────────────────────────
AD.reset!
assert('reset_clears_runs', AD.list_runs[:total] == 0 && AD.get_run(rid)[:reason] == 'run_not_found')

puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
