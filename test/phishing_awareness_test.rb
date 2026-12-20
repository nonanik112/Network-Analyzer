# encoding: UTF-8
# test/phishing_awareness_test.rb
# Farkındalık amaçlı phishing tatbikatı birim testleri.
# Ağa çıkılmaz, SMTP kullanılmaz; gönderim enjekte edilen deliverer ile yapılır.
# Form/parola/veri toplama olmadığı ve raporlamanın yalnızca departman
# düzeyinde toplu olduğu doğrulanır.
require 'json'
require 'tmpdir'
require 'fileutils'
require_relative '../lib/network_analyzer/phishing_awareness'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

PA = NetworkAnalyzer::PhishingAwareness
PA.reset!

ALLOW = ->(_domain, action) { action == 'phishing' }
DENY = ->(_domain, _action) { false }
BOOM = ->(_domain, _action) { raise 'scope engine down' }

SMTP_ENV_KEYS = %w[
  NETANALYZER_PHISHING_SMTP_HOST NETANALYZER_PHISHING_SMTP_PORT
  NETANALYZER_PHISHING_SMTP_FROM NETANALYZER_PHISHING_SMTP_USER
  NETANALYZER_PHISHING_SMTP_PASSWORD NETANALYZER_PHISHING_SMTP_AUTH
  NETANALYZER_PHISHING_SMTP_STARTTLS
].freeze

def with_clean_smtp_env
  saved = SMTP_ENV_KEYS.each_with_object({}) { |k, h| h[k] = ENV[k] }
  SMTP_ENV_KEYS.each { |k| ENV.delete(k) }
  yield
ensure
  saved.each { |k, v| v.nil? ? ENV.delete(k) : ENV[k] = v }
end

def base_allow(overrides = {})
  {
    loaded: true,
    allowed_domains: ['farkindalik.test'],
    allowed_recipients: [],
    own_test_domain: 'farkindalik.test',
    from_address: 'farkindalik@farkindalik.test',
    max_recipients_per_campaign: 5,
    max_sends_per_minute: 120
  }.merge(overrides)
end

def denied_audit(audit)
  audit.last && audit.last[:action] == 'phishing_simulation' && audit.last[:result][:status] == 'denied'
end

with_clean_smtp_env do
  # -- Durum ve yapılandırma -------------------------------------------------
  st = PA.status
  assert('status_ok', st[:available] == true && st[:allowlist_loaded] == true &&
         st[:own_test_domain] == 'farkindalik.test' && st[:requires_consent] == true &&
         st[:requires_authorized] == true && st[:requires_scope] == true &&
         st[:aggregate_only] == true && st[:no_credentials_collected] == true &&
         st[:no_forms] == true && st[:simulated] == false,
         st.slice(:available, :own_test_domain).inspect)
  assert('status_smtp_not_configured', st[:smtp_configured] == false, st[:smtp_configured].inspect)
  assert('templates_neutral', st[:templates].map { |t| t[:id] }.sort == %w[attachment_check link_check payment_check] &&
         st[:templates].all? { |t| t[:name].to_s.include?('Tatbikat') })
  assert('safety_note_no_credentials', st[:safety_note].include?('form') &&
         st[:safety_note].include?('departman') && st[:safety_note].include?('bireysel sonuç'))

  # Allowlist dosya yükleme ve sert sınırlar
  Dir.mktmpdir('phishing-allow') do |dir|
    missing = PA.load_allowlist(path: File.join(dir, 'yok.json'))
    assert('allowlist_missing_fail_closed', missing[:loaded] == false && missing[:reason] == 'allowlist_file_missing')

    bad = File.join(dir, 'bad.json')
    File.write(bad, '{not-json')
    assert('allowlist_invalid_json', PA.load_allowlist(path: bad)[:reason].to_s.start_with?('invalid_json'))

    empty = File.join(dir, 'empty.json')
    File.write(empty, JSON.generate('allowed_domains' => []))
    assert('allowlist_no_domains', PA.load_allowlist(path: empty)[:reason] == 'no_allowed_domains')

    mismatch = File.join(dir, 'mismatch.json')
    File.write(mismatch, JSON.generate('allowed_domains' => ['a.test'], 'own_test_domain' => 'b.test'))
    assert('allowlist_own_domain_not_listed',
           PA.load_allowlist(path: mismatch)[:reason] == 'own_test_domain_not_allowlisted')

    capped = File.join(dir, 'capped.json')
    File.write(capped, JSON.generate(
      'allowed_domains' => ['farkindalik.test'], 'own_test_domain' => 'farkindalik.test',
      'allowed_recipients' => ['Bir@Farkindalik.Test'], 'max_recipients_per_campaign' => 99_999,
      'max_sends_per_minute' => 99_999
    ))
    loaded = PA.load_allowlist(path: capped)
    assert('allowlist_caps_applied',
           loaded[:loaded] == true && loaded[:max_recipients_per_campaign] == PA::MAX_RECIPIENTS_HARD &&
           loaded[:max_sends_per_minute] == PA::MAX_SENDS_PER_MINUTE_HARD &&
           loaded[:allowed_recipients] == ['bir@farkindalik.test'], loaded.inspect)
  end

  # -- Şablonlar: nötr, formsuz, veri toplamayan ----------------------------
  mail = PA.render_template('link_check', 'http://127.0.0.1:4599/phishing/education/abc', 'Finans')
  assert('template_rendered', mail.is_a?(Hash) && mail[:subject].include?('Güvenlik Tatbikatı') &&
         mail[:text_body].include?('/phishing/education/abc') &&
         mail[:html_body].include?('http://127.0.0.1:4599/phishing/education/abc'))
  assert('template_no_form_or_collection',
         !mail[:html_body].match?(/<form|<input|<textarea|<script|<iframe/i) &&
         !mail[:text_body].downcase.include?('şifre') &&
         mail[:text_body].include?('hiçbir veri toplanmaz'))
  assert('template_unknown_nil', PA.render_template('bogus', 'http://x') == nil)

  # -- Onay / yetki / allowlist / kapsam kapıları ---------------------------
  base = base_allow
  audit = []
  cb = ->(payload) { audit << payload }
  recs = [{ email: 'a@farkindalik.test', department: 'Finans' }]

  r = PA.create_campaign(recipients: recs, consent: false, authorized: true, scope_check: ALLOW,
                         audit: cb, allowlist: base, campaign_id: 'gate-1')
  assert('gate_consent_required', r[:status] == 'denied' && r[:reason] == 'consent_required' &&
         r[:simulated] == false && denied_audit(audit), r.inspect)
  assert('gate_consent_required_not_stored', PA.campaign('gate-1').nil?)

  r = PA.create_campaign(recipients: recs, consent: true, authorized: false, scope_check: ALLOW,
                         audit: cb, allowlist: base, campaign_id: 'gate-2')
  assert('gate_authorized_required', r[:status] == 'denied' && r[:reason] == 'consent_required')

  r = PA.create_campaign(recipients: recs, consent: 'false', authorized: true, scope_check: ALLOW,
                         audit: cb, allowlist: base)
  assert('gate_false_string_rejected', r[:reason] == 'consent_required')

  r = PA.create_campaign(recipients: recs, consent: true, authorized: true, scope_check: ALLOW,
                         audit: cb, allowlist: { loaded: false, reason: 'allowlist_file_missing' })
  assert('gate_allowlist_unavailable', r[:status] == 'denied' && r[:reason] == 'allowlist_file_missing')

  r = PA.create_campaign(recipients: recs, consent: true, authorized: true, scope_check: ALLOW,
                         audit: cb, allowlist: { loaded: true })
  assert('gate_invalid_allowlist', r[:status] == 'denied' && r[:reason] == 'invalid_allowlist')

  r = PA.create_campaign(recipients: recs, template: 'yok', consent: true, authorized: true,
                         scope_check: ALLOW, audit: cb, allowlist: base)
  assert('gate_invalid_template', r[:status] == 'error' && r[:reason] == 'invalid_template')

  r = PA.create_campaign(recipients: ['gecersiz-adres'], consent: true, authorized: true,
                         scope_check: ALLOW, audit: cb, allowlist: base)
  assert('gate_invalid_recipient', r[:status] == 'error' && r[:reason] == 'invalid_recipient' &&
         r[:invalid_count] == 1)

  r = PA.create_campaign(recipients: [], consent: true, authorized: true,
                         scope_check: ALLOW, audit: cb, allowlist: base)
  assert('gate_no_recipients', r[:status] == 'error' && r[:reason] == 'no_recipients')

  r = PA.create_campaign(
    recipients: %w[a@farkindalik.test b@farkindalik.test c@farkindalik.test],
    consent: true, authorized: true, scope_check: ALLOW, audit: cb,
    allowlist: base.merge(max_recipients_per_campaign: 2), deliverer: ->(_r, _m, _s) { { ok: true } }
  )
  assert('gate_recipient_limit', r[:status] == 'denied' && r[:reason] == 'recipient_limit_exceeded')

  r = PA.create_campaign(recipients: ['disari@example.com'], consent: true, authorized: true,
                         scope_check: ALLOW, audit: cb, allowlist: base,
                         deliverer: ->(_r, _m, _s) { { ok: true } })
  assert('gate_recipient_not_allowlisted', r[:status] == 'denied' && r[:reason] == 'recipient_not_allowlisted' &&
         r[:denied_count] == 1)

  r = PA.create_campaign(recipients: recs, consent: true, authorized: true, scope_check: nil,
                         audit: cb, allowlist: base)
  assert('gate_scope_check_unavailable', r[:status] == 'denied' && r[:reason] == 'scope_check_unavailable')

  r = PA.create_campaign(recipients: recs, consent: true, authorized: true, scope_check: DENY,
                         audit: cb, allowlist: base, campaign_id: 'gate-scope')
  assert('gate_out_of_scope', r[:status] == 'denied' && r[:reason] == 'target_out_of_scope' &&
         r[:domain] == 'farkindalik.test' && PA.campaign('gate-scope').nil?)

  r = PA.create_campaign(recipients: recs, consent: true, authorized: true, scope_check: BOOM,
                         audit: cb, allowlist: base)
  assert('gate_scope_fail_closed', r[:status] == 'denied' && r[:reason] == 'target_out_of_scope')

  r = PA.create_campaign(recipients: recs, consent: true, authorized: true, scope_check: ALLOW,
                         audit: cb, allowlist: base, base_url: 'ftp://farkindalik.test')
  assert('gate_invalid_base_scheme', r[:status] == 'error' && r[:reason] == 'invalid_base_url')

  r = PA.create_campaign(recipients: recs, consent: true, authorized: true, scope_check: ALLOW,
                         audit: cb, allowlist: base, base_url: 'http://169.254.169.254/')
  assert('gate_base_url_blocked_host', r[:status] == 'error' && r[:reason] == 'invalid_base_url')

  # SMTP gönderen alan adı kendi test alan adı olmalı
  ENV['NETANALYZER_PHISHING_SMTP_HOST'] = '127.0.0.1'
  ENV['NETANALYZER_PHISHING_SMTP_FROM'] = 'sahte@example.com'
  r = PA.create_campaign(recipients: recs, consent: true, authorized: true, scope_check: ALLOW,
                         audit: cb, allowlist: base, deliverer: ->(_r, _m, _s) { { ok: true } })
  assert('gate_smtp_from_domain', r[:status] == 'denied' && r[:reason] == 'smtp_from_domain_not_allowed')
  ENV.delete('NETANALYZER_PHISHING_SMTP_HOST')
  ENV.delete('NETANALYZER_PHISHING_SMTP_FROM')

  # SMTP yoksa ve custom deliverer yoksa sahte "gönderildi" üretilmez
  r = PA.create_campaign(recipients: recs, consent: true, authorized: true, scope_check: ALLOW,
                         audit: cb, allowlist: base)
  assert('gate_smtp_unavailable_no_fake_send',
         r[:status] == 'unavailable' && r[:reason] == 'smtp_not_configured' && r[:simulated] == false)

  # -- Kampanya oluşturma, benzersiz opak token, teslim, tıklama -------------
  PA.reset!
  sent_mails = []
  deliverer = lambda do |recipient, mail_item, _smtp|
    sent_mails << { recipient: recipient, mail: mail_item }
    { ok: true }
  end
  audit = []
  cb = ->(payload) { audit << payload }
  recipients = [
    { email: 'bir@farkindalik.test', department: 'Finans' },
    { email: 'iki@farkindalik.test', department: 'İK' }
  ]

  created = PA.create_campaign(
    recipients: recipients, template: 'link_check', consent: 'evet', authorized: 'true',
    scope_check: ALLOW, audit: cb, allowlist: base, deliverer: deliverer,
    base_url: 'http://127.0.0.1:4599/', campaign_id: 'camp-1'
  )
  assert('create_queued', created[:campaign_id] == 'camp-1' && created[:status] == 'queued' &&
         created[:recipient_count] == 2 && created[:aggregate_only] == true &&
         created[:no_per_person_results] == true && created[:no_credentials_collected] == true &&
         created[:no_forms] == true && created[:simulated] == false &&
         created[:source] == 'phishing_awareness', created.inspect)
  assert('create_departments_initial',
         created[:departments].sort_by { |d| d[:department] } == [
           { department: 'Finans', sent: 0, clicked_unique: 0, click_rate: 0.0 },
           { department: 'İK', sent: 0, clicked_unique: 0, click_rate: 0.0 }
         ], created[:departments].inspect)
  summary_json = JSON.generate(created)
  assert('create_summary_no_emails_or_tokens',
         !summary_json.include?('bir@farkindalik.test') && !summary_json.include?('iki@farkindalik.test') &&
         !summary_json.include?('token') && !summary_json.include?('recipients'))
  assert('create_audited', audit.any? { |a| a[:action] == 'phishing_simulation' && a[:result][:event] == 'created' })

  final = PA.deliver('camp-1', audit: cb)
  assert('deliver_completed', final[:status] == 'completed' && final[:delivered] == 2 &&
         final[:failed] == 0 && final[:recipient_count] == 2 && final[:aggregate_only] == true, final.inspect)
  assert('deliver_two_mails', sent_mails.length == 2)
  urls = sent_mails.map { |m| m[:mail][:text_body][%r{http://127\.0\.0\.1:4599/phishing/education/\S+}] }
  tokens = urls.map { |u| u.to_s.split('/').last }
  assert('deliver_unique_opaque_tokens',
         tokens.uniq.length == 2 && tokens.all? { |t| t.length >= 24 && t.match?(/\A[A-Za-z0-9_-]+\z/) },
         tokens.inspect)
  assert('deliver_mails_formsuz',
         sent_mails.all? { |m| !m[:mail][:html_body].match?(/<form|<input|<textarea|<script/i) &&
                               m[:mail][:subject].include?('Güvenlik Tatbikatı') })
  assert('deliver_audited', audit.any? { |a| a[:action] == 'phishing_simulation' && a[:result][:status] == 'completed' })

  click1 = PA.record_click(tokens[0], audit: cb)
  assert('click_recorded_aggregate_only',
         click1[:found] == true && click1[:status] == 'recorded' && click1[:campaign_id] == 'camp-1' &&
         %w[Finans İK].include?(click1[:department]) && !click1.key?(:email) && click1[:simulated] == false,
         click1.inspect)
  summary = PA.campaign('camp-1')
  clicked_dept = summary[:departments].find { |d| d[:department] == click1[:department] }
  other_dept = summary[:departments].find { |d| d[:department] != click1[:department] }
  assert('click_updates_department_only',
         summary[:clicked_unique] == 1 && summary[:click_rate] == 0.5 &&
         clicked_dept[:clicked_unique] == 1 && clicked_dept[:click_rate] == 1.0 &&
         other_dept[:clicked_unique] == 0 && other_dept[:click_rate] == 0.0,
         summary[:departments].inspect)
  again = PA.record_click(tokens[0])
  assert('click_idempotent', again[:found] == true && PA.campaign('camp-1')[:clicked_unique] == 1)
  bad = PA.record_click('bilinmeyen-token')
  assert('unknown_token_rejected', bad[:found] == false && bad[:status] == 'unknown_token')
  assert('click_audited', audit.any? { |a| a[:action] == 'phishing_education_click' && a[:result][:clicked] == true })
  final_json = JSON.generate(summary)
  assert('campaign_summary_no_personal_data',
         !final_json.include?('bir@farkindalik.test') && !final_json.include?('iki@farkindalik.test') &&
         !final_json.include?(tokens[0]) && !final_json.include?(tokens[1]) &&
         !final_json.include?('clicked_at')) # bireysel tıklama zamanı sızmaz

  # Tekrar deliver no-op döner, yeniden gönderim yok
  before_count = sent_mails.length
  again_deliver = PA.deliver('camp-1')
  assert('deliver_idempotent', again_deliver[:status] == 'completed' && sent_mails.length == before_count)

  # Eğitim sayfası: formsuz, giriş alanı yok, izleme yok, CSP kısıtlı
  page_found = PA.education_page_html(found: true)
  page_unknown = PA.education_page_html(found: false)
  [page_found, page_unknown].each_with_index do |page, idx|
    assert("education_page_#{idx}_no_form_or_input",
           page.include?('Bu bir güvenlik tatbikatıydı') &&
           !page.match?(/<form|<input|<textarea|<select|<button|<script|<iframe/i) &&
           !page.downcase.include?('type="password"') &&
           !page.include?('http://') && !page.include?('https://'))
    assert("education_page_#{idx}_csp_and_no_tracking",
           page.include?('Content-Security-Policy') && page.include?("default-src 'none'") &&
           !page.include?('cookie') && !page.include?('fetch(') && !page.include?('XMLHttpRequest'))
  end

  # -- Hatalı / kısmi teslim, iptal ------------------------------------------
  PA.reset!
  failing = ->(_r, _m, _s) { false }
  PA.create_campaign(recipients: [{ email: 'a@farkindalik.test', department: 'Finans' }],
                     consent: true, authorized: true, scope_check: ALLOW, allowlist: base,
                     deliverer: failing, campaign_id: 'fail-1', base_url: 'http://127.0.0.1:4599')
  failed = PA.deliver('fail-1')
  assert('deliver_failure_not_fake_success',
         failed[:status] == 'error' && failed[:delivered] == 0 && failed[:failed] == 1 &&
         failed[:error] == 'delivery_failed' && failed[:simulated] == false, failed.inspect)

  PA.reset!
  PA.create_campaign(recipients: recipients, consent: true, authorized: true, scope_check: ALLOW,
                     allowlist: base, deliverer: deliverer, campaign_id: 'cancel-1')
  cancelled = PA.cancel_campaign('cancel-1', audit: cb)
  assert('cancel_campaign', cancelled[:status] == 'cancelled' && cancelled[:campaign_id] == 'cancel-1')
  assert('cancel_audited', audit.any? { |a| a[:action] == 'phishing_simulation_cancel' })
  assert('cancel_deliver_noop', PA.deliver('cancel-1')[:status] == 'cancelled')
  assert('cancel_unknown_error', PA.cancel_campaign('yok')[:reason] == 'campaign_not_found')
  assert('deliver_unknown_error', PA.deliver('yok')[:reason] == 'campaign_not_found')

  # Listeleme ve created_at sıralaması
  PA.reset!
  PA.create_campaign(recipients: [{ email: 'a@farkindalik.test', department: 'X' }],
                     consent: true, authorized: true, scope_check: ALLOW, allowlist: base,
                     deliverer: deliverer, campaign_id: 'list-1', now: Time.at(1_800_000_000))
  PA.create_campaign(recipients: [{ email: 'b@farkindalik.test', department: 'Y' }],
                     consent: true, authorized: true, scope_check: ALLOW, allowlist: base,
                     deliverer: deliverer, campaign_id: 'list-2', now: Time.at(1_800_000_100))
  assert('list_campaigns_sorted', PA.list_campaigns.map { |c| c[:campaign_id] } == %w[list-1 list-2])
  assert('templates_endpoint_shape', PA.templates.all? { |t| t.key?(:id) && t.key?(:name) })
end

puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
