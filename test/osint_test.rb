# test/osint_test.rb
# OSINT / Exposure Audit ve OsintHunter çevrimdışı birim testleri.
# Ağ isteği atılmaz; ağ çağrıları stub'lanır, ağ gerektiren yollar
# yalnızca ret/doğrulama kapıları üzerinden sınanır.
require 'tmpdir'
require 'json'
require 'base64'
require 'time'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

# Singleton metodu geçici olarak değiştirir ve çıkışta geri koyar.
def with_stub(mod, name, impl)
  sc = mod.singleton_class
  priv = sc.private_method_defined?(name)
  had = sc.method_defined?(name) || priv
  orig = had ? sc.instance_method(name) : nil
  sc.define_method(name) { |*args, **kwargs, &blk| impl.call(*args, **kwargs, &blk) }
  sc.send(:private, name) if priv
  yield
ensure
  if orig
    sc.define_method(name, orig)
    sc.send(:private, name) if priv
  else
    begin; sc.send(:remove_method, name); rescue StandardError; end
  end
end

Dir.mktmpdir do |dir|
  assets_file = File.join(dir, 'osint_assets.json')
  ENV['NETANALYZER_OSINT_ASSETS'] = assets_file
  # Önce yalnızca e-posta: assets_configured bunu da saymalı.
  File.write(assets_file, JSON.generate('emails' => ['me@example.com']))

  require_relative '../lib/network_analyzer/osint_engine'
  require_relative '../lib/network_analyzer/osint_hunter'
  require_relative '../lib/network_analyzer/evidence_store'
  require_relative '../lib/network_analyzer/report_builder'

  OE = NetworkAnalyzer::OsintEngine
  OH = NetworkAnalyzer::OsintHunter
  ES = NetworkAnalyzer::EvidenceStore

  # ── Kanıt filtresi: yalnızca gerçek sonuçlar rapora girer ─────────────
  assert('es_recordable_completed', ES.recordable_result?('status' => 'completed', 'ok' => true))
  assert('es_recordable_no_record', ES.recordable_result?('status' => 'no_record'))
  assert('es_recordable_statusless', ES.recordable_result?('findings' => []))
  assert('es_reject_reason_without_status',
         !ES.recordable_result?('ok' => false, 'status' => 'error', 'reason' => 'refused_not_self_asset'))
  %w[error refused denied unavailable skipped not_found timeout failed cancelled scoring_error unknown blocked].each do |st|
    assert("es_reject_#{st}", !ES.recordable_result?('status' => st))
  end
  assert('es_reject_ok_false', !ES.recordable_result?('status' => 'completed', 'ok' => false))
  assert('es_reject_error_without_success', !ES.recordable_result?('error' => 'boom'))
  assert('es_reject_parse_error_reason',
         !ES.recordable_result?('status' => 'completed', 'reason' => 'parse_error'))
  assert('es_reject_suffix_error_reason',
         !ES.recordable_result?('status' => 'completed', 'reason' => 'yara_error'))
  assert('es_recordable_no_packets', ES.recordable_result?('status' => 'completed', 'reason' => 'no_packets'))
  assert('es_reject_non_hash', !ES.recordable_result?(['x']) && !ES.recordable_result?(nil))

  # ── OsintEngine: durum ve saf yardımcılar ─────────────────────────────
  st = OE.status
  assert('oe_status_email_assets_configured',
         st[:status] == 'available' && st[:assets_configured] == true &&
           st[:allowlisted_email_count] == 1 && st[:self_only] == true && st[:simulated] == false,
         st.slice(:assets_configured, :allowlisted_email_count).inspect)
  assert('oe_status_capabilities',
         %w[self_ip dns_resolver dns_inventory dns_posture mail_headers exposure audit].all? { |c| st[:capabilities].include?(c) })
  lc = OE.leak_config
  assert('oe_leak_config', lc[:status] == 'available' && lc[:self_only] == true &&
         lc[:stun_servers].is_a?(Array) && lc[:simulated] == false)
  pb = OE.playbook
  assert('oe_playbook_advisory', pb[:status] == 'available' && pb[:advisory] == true &&
         pb[:case_specific_attribution] == 'not_attributed' && Array(pb[:scenarios]).size >= 3)
  cv = OE.client_view('127.0.0.1', { 'user-agent' => 'TestUA/1.0', 'accept-language' => 'tr' })
  assert('oe_client_view_local', cv[:status] == 'completed' && cv[:simulated] == false &&
         cv[:seen_by_server][:remote_ip] == '127.0.0.1' && cv[:seen_by_server][:user_agent] == 'TestUA/1.0')

  assert('oe_normalize_domain',
         OE.send(:normalize_domain, 'https://Example.COM/path?x=1') == 'example.com' &&
           OE.send(:normalize_domain, 'example.com.') == 'example.com' &&
           OE.send(:normalize_domain, 'not a domain').nil?)
  assert('oe_normalize_ip',
         OE.send(:normalize_ip, '[2001:db8::1]') == '2001:db8::1' &&
           OE.send(:normalize_ip, '8.8.8.8') == '8.8.8.8' &&
           OE.send(:normalize_ip, '10.0.0.1/24').nil? && OE.send(:normalize_ip, 'nope').nil?)
  assert('oe_public_ip_ranges',
         OE.send(:public_ip?, '8.8.8.8') && !OE.send(:public_ip?, '10.0.0.1') &&
           !OE.send(:public_ip?, '203.0.113.5') && !OE.send(:public_ip?, '2001:db8::1'))

  # ── Yetki kapıları: yalnızca kendi varlıkları ─────────────────────────
  File.write(assets_file, JSON.generate(
    'ips' => ['1.1.1.1'], 'domains' => ['example.com'], 'emails' => ['me@example.com']
  ))

  with_stub(OE, :own_public_ip, proc { '9.9.9.9' }) do
    r = OE.send(:authorize_ip, '1.1.1.1')
    assert('oe_auth_ip_allowlisted', r[:ok] == true && r[:basis] == 'allowlisted', r.inspect)
    r = OE.send(:authorize_ip, '9.9.9.9')
    assert('oe_auth_ip_own_public', r[:ok] == true && r[:basis] == 'own_public_ip', r.inspect)
    r = OE.send(:authorize_ip, '8.8.8.8')
    assert('oe_auth_ip_refused_third_party',
           r[:ok] == false && r[:reason] == 'refused_not_self_asset' && r[:status] == 'error' && r[:simulated] == false,
           r.inspect)
    r = OE.send(:authorize_ip, '10.0.0.5')
    assert('oe_auth_ip_private_local', r[:ok] == true && r[:basis] == 'private_or_local', r.inspect)
  end

  with_stub(OE, :own_public_ip, proc { '9.9.9.9' }) do
    r = OE.send(:authorize_domain, 'example.com')
    assert('oe_auth_domain_allowlisted', r[:ok] == true && r[:basis] == 'allowlisted', r.inspect)
    with_stub(OE, :resolve_domain_ips, proc { |_d| ['8.8.8.8'] }) do
      r = OE.send(:authorize_domain, 'thirdparty.example')
      assert('oe_auth_domain_refused_third_party',
             r[:ok] == false && r[:reason] == 'refused_not_self_asset', r.inspect)
    end
    with_stub(OE, :resolve_domain_ips, proc { |_d| ['10.0.0.5'] }) do
      r = OE.send(:authorize_domain, 'internal.example')
      assert('oe_auth_domain_private_local', r[:ok] == true && r[:basis] == 'private_or_local', r.inspect)
    end
  end

  r = OE.send(:authorize_email, 'me@example.com', {})
  assert('oe_auth_email_consent_required', r[:ok] == false && r[:reason] == 'consent_required', r.inspect)
  r = OE.send(:authorize_email, 'me@example.com', { 'consent' => true })
  assert('oe_auth_email_authorized_required', r[:ok] == false && r[:reason] == 'consent_required', r.inspect)
  r = OE.send(:authorize_email, 'other@example.com', { 'consent' => true, 'authorized' => true })
  assert('oe_auth_email_refused_third_party', r[:ok] == false && r[:reason] == 'refused_not_self_asset', r.inspect)
  r = OE.send(:authorize_email, 'me@example.com', { 'consent' => true, 'authorized' => true })
  assert('oe_auth_email_allowlisted', r[:ok] == true && r[:basis] == 'allowlisted_email', r.inspect)
  File.write(assets_file, JSON.generate('ips' => [], 'domains' => [], 'emails' => []))
  r = OE.send(:authorize_email, 'me@example.com', { 'consent' => true, 'authorized' => true })
  assert('oe_auth_email_empty_allowlist_refused',
         r[:ok] == false && r[:reason] == 'refused_not_self_asset', r.inspect)
  File.write(assets_file, JSON.generate(
    'ips' => ['1.1.1.1'], 'domains' => ['example.com'], 'emails' => ['me@example.com']
  ))

  # ── Exposure / maruziyet kapıları ────────────────────────────────────
  with_stub(OE, :own_public_ip, proc { '9.9.9.9' }) do
    r = OE.exposure('ip' => '8.8.8.8')
    assert('oe_exposure_ip_refused',
           r[:status] == 'error' && r[:reason] == 'refused_not_self_asset', r.inspect)
    with_stub(OE, :resolve_domain_ips, proc { |_d| ['8.8.8.8'] }) do
      r2 = OE.exposure('domain' => 'thirdparty.example')
      assert('oe_exposure_domain_refused',
             r2[:status] == 'error' && r2[:reason] == 'refused_not_self_asset', r2.inspect)
    end
  end
  r = OE.exposure('email' => 'me@example.com')
  assert('oe_exposure_email_consent_required',
         r[:status] == 'error' && r[:reason] == 'consent_required', r.inspect)
  r = OE.exposure('email' => 'me@example.com', 'consent' => true)
  assert('oe_exposure_email_authorized_required',
         r[:status] == 'error' && r[:reason] == 'consent_required', r.inspect)
  r = OE.exposure('email' => 'other@example.com', 'consent' => true, 'authorized' => true)
  assert('oe_exposure_email_refused_third_party',
         r[:status] == 'error' && r[:reason] == 'refused_not_self_asset', r.inspect)
  with_stub(OE, :hibp_lookup, proc { |*_| { status: 'completed', source: 'hibp', count: 0, breaches: [] } }) do
    r = OE.exposure('email' => 'me@example.com', 'consent' => true, 'authorized' => true)
    assert('oe_exposure_email_completed',
           r[:status] == 'completed' && r[:breach_check][:status] == 'completed' && r[:simulated] == false,
           r.inspect)
  end

  # ── Kaynak yoksa uydurma yok: unavailable ─────────────────────────────
  with_stub(OE, :http_get, proc { |*_a, **_k| { ok: false, error: 'timeout' } }) do
    r = OE.self_ip(force: true)
    assert('oe_self_ip_all_unavailable',
           r[:status] == 'unavailable' && r[:reason] == 'all_ip_sources_unavailable' &&
             !r.key?(:ip) && r[:simulated] == false, r.inspect)
    r = OE.dns_resolver
    assert('oe_dns_resolver_unavailable',
           r[:status] == 'unavailable' && r[:reason] == 'resolver_source_unavailable', r.inspect)
  end

  dead_doh = proc { |*_| { values: [], ad: false, status_code: nil, source: nil, error: 'timeout' } }
  with_stub(OE, :doh_records, dead_doh) do
    r = OE.dns_posture('domain' => 'example.com')
    assert('oe_dns_posture_all_unavailable',
           r[:status] == 'unavailable' && r[:reason] == 'doh_unavailable' &&
             r[:observations] == [] && r[:simulated] == false, r.inspect)
  end
  partial_doh = proc do |name, type|
    if name == 'example.com' && type == 'TXT'
      { values: [], ad: false, status_code: 0, source: 'cloudflare_doh' }
    elsif name == 'example.com' && type == 'A'
      { values: ['93.184.216.34'], ad: true, status_code: 0, source: 'cloudflare_doh' }
    else
      { values: [], ad: false, status_code: nil, source: nil, error: 'timeout' }
    end
  end
  with_stub(OE, :doh_records, partial_doh) do
    r = OE.dns_posture('domain' => 'example.com')
    ids = Array(r[:observations]).map { |o| o[:id] }
    assert('oe_dns_posture_partial_sources',
           r[:status] == 'completed' && ids.include?('spf_missing') &&
             !ids.include?('dmarc_missing') && !ids.include?('mta_sts_missing') &&
             ids.include?('some_dns_sources_unavailable') && r[:dnssec][:validated_ad] == true,
           ids.inspect)
  end

  with_stub(OE, :reverse_dns, proc { |*_| { status: 'unavailable', reason: 'no_ptr_record' } }) do
    with_stub(OE, :abuseipdb_lookup, proc { |*_| { status: 'unavailable', reason: 'api_key_missing' } }) do
      with_stub(OE, :shodan_internetdb, proc { |*_| { status: 'unavailable', reason: 'timeout' } }) do
        r = OE.ip_reputation('ip' => '1.1.1.1')
        assert('oe_ip_reputation_all_unavailable',
               r[:status] == 'unavailable' && r[:reason] == 'all_sources_unavailable', r.inspect)
      end
      with_stub(OE, :shodan_internetdb, proc { |*_| { status: 'no_record', source: 'shodan_internetdb' } }) do
        r = OE.ip_reputation('ip' => '1.1.1.1')
        assert('oe_ip_reputation_observed',
               r[:status] == 'completed' && r[:internetdb][:status] == 'no_record', r.inspect)
      end
    end
  end

  # ── E-posta başlık analizi (yerel) ───────────────────────────────────
  body_html = '<html><body><img src="https://track.evil.example/p.gif" width="1" height="1">' \
              '<a href="https://login.evil.example/verify">Giriş</a></body></html>'
  raw_mail = [
    'Received: from relay.example.net (relay.example.net [8.8.4.4])',
    '    by mx.example.org with ESMTPS id abc',
    'From: "Bank Destek" <no-reply@bank.example>',
    'Reply-To: "Bank Destek" <evil@evil.example>',
    'Return-Path: <bounce@bank.example>',
    'Message-ID: <123@bank.example>',
    'Subject: Hesabınız doğrulanmalı',
    'Content-Type: text/html; charset=utf-8',
    'Content-Transfer-Encoding: base64',
    '',
    Base64.strict_encode64(body_html)
  ].join("\n")
  r = OE.mail_headers('raw' => raw_mail)
  mismatch_ids = Array(r[:mismatches]).map { |m| m[:id] }
  obs_ids = Array(r[:observations]).map { |o| o[:id] }
  assert('oe_mail_headers_parsed',
         r[:status] == 'completed' && r[:local_only] == true &&
           r[:sender_ip_observable] == false && r[:from][:address] == 'no-reply@bank.example' &&
           r[:reply_to][:address] == 'evil@evil.example',
         r[:from].inspect)
  assert('oe_mail_headers_mismatch', mismatch_ids.include?('reply_to_domain_mismatch') &&
         !mismatch_ids.include?('return_path_domain_mismatch'), mismatch_ids.inspect)
  assert('oe_mail_headers_tracking',
         r[:content][:tracking_pixel_candidates].length >= 1 &&
           r[:content][:remote_images] >= 1 &&
           r[:content][:link_hosts].key?('login.evil.example') &&
           obs_ids.include?('tracking_pixel') && obs_ids.include?('remote_images'))
  assert('oe_mail_headers_received_chain',
         r[:received_chain][:count] == 1 && r[:received_chain][:relay_ips].include?('8.8.4.4'))
  assert('oe_mail_headers_no_attribution', r[:verdict][:status] == 'not_claimed')
  r = OE.mail_headers({})
  assert('oe_mail_headers_raw_required', r[:status] == 'error' && r[:reason] == 'raw_headers_required')

  # ── Toplu denetim ────────────────────────────────────────────────────
  r = OE.audit('checks' => ['bogus'])
  assert('oe_audit_unknown_check',
         r[:status] == 'error' && r[:checks]['bogus'][:reason] == 'unknown_check' && r[:simulated] == false)
  r = OE.audit('checks' => ['playbook'])
  assert('oe_audit_available_top',
         r[:status] == 'available' && r[:available] == 1 && r[:completed] == 0 &&
           r[:checks]['playbook'][:status] == 'available')
  r = OE.audit('checks' => %w[playbook bogus])
  assert('oe_audit_mixed_top', r[:status] == 'available' && r[:available] == 1 && r[:checks]['bogus'][:status] == 'error')

  # ── OsintHunter: çekirdek kapılar ────────────────────────────────────
  oh_status = OH.status
  assert('oh_status', oh_status[:status] == 'available' && oh_status[:consent_required] == true &&
         oh_status[:modes].include?('social') && oh_status[:sites_loaded].to_i > 0 && oh_status[:simulated] == false)
  assert('oh_consent_truthy',
         OH.consent?('consent' => true, 'authorized' => true) &&
           OH.consent?('consent' => 'true', 'authorized' => 'evet') &&
           !OH.consent?('consent' => true) &&
           !OH.consent?('consent' => 'false', 'authorized' => true))
  assert('oh_private_ranges',
         %w[10.0.0.1 172.16.0.1 192.168.1.1 100.64.0.1 192.0.2.1 198.51.100.1
            203.0.113.1 2001:db8::1].all? { |ip| OH.private_ip?(ip) } &&
           !OH.private_ip?('8.8.8.8') && !OH.private_ip?('1.1.1.1'))

  r = OH.run('type' => 'bogus', 'value' => 'x')
  assert('oh_run_unknown_type', r[:status] == 'error' && r[:error] == 'unknown_type' &&
         r[:allowed] == OH::MODULES)
  r = OH.run('type' => 'username', 'value' => '')
  assert('oh_run_value_required', r[:status] == 'error' && r[:error] == 'value_required')
  r = OH.run('type' => 'username', 'value' => 'x')
  assert('oh_run_consent_required', r[:status] == 'error' && r[:error] == 'consent_required')
  r = OH.run('type' => 'username', 'value' => 'x', 'consent' => true, 'authorized' => false)
  assert('oh_run_authorized_required', r[:status] == 'error' && r[:error] == 'consent_required')

  r = OH.run('type' => 'ip', 'value' => '10.0.0.1', 'consent' => true, 'authorized' => true)
  assert('oh_run_ip_private_refused',
         r[:status] == 'error' && r[:error] == 'private_or_reserved_target' &&
           r[:simulated] == false && r[:module] == 'ip' && r[:id].is_a?(String), r.inspect)
  r = OH.run('type' => 'ip', 'value' => '192.0.2.5', 'consent' => true, 'authorized' => true)
  assert('oh_run_ip_reserved_refused', r[:status] == 'error' && r[:error] == 'private_or_reserved_target')
  r = OH.run('type' => 'ip', 'value' => '8.8.8.8/24', 'consent' => true, 'authorized' => true)
  assert('oh_run_ip_cidr_invalid', r[:status] == 'error' && r[:error] == 'invalid_ip')
  r = OH.run('type' => 'username', 'value' => 'bad user!', 'consent' => true, 'authorized' => true,
             'options' => { 'limit' => 1 })
  assert('oh_run_invalid_username_enveloped',
         r[:status] == 'error' && r[:error] == 'invalid_username' &&
           r[:module] == 'username' && r[:input] == 'bad user!' &&
           r[:simulated] == false && r[:consent] == true &&
           r[:started_at].is_a?(String) && r[:elapsed_ms].is_a?(Numeric))
  r = OH.run('type' => 'social', 'value' => 'bad user!', 'consent' => true, 'authorized' => true)
  assert('oh_run_invalid_social_username', r[:status] == 'error' && r[:error] == 'invalid_username')
  r = OH.run('type' => 'domain', 'value' => 'not a domain', 'consent' => true, 'authorized' => true)
  assert('oh_run_invalid_domain', r[:status] == 'error' && r[:error] == 'invalid_domain')
  r = OH.run('type' => 'email', 'value' => 'bad', 'consent' => true, 'authorized' => true)
  assert('oh_run_invalid_email', r[:status] == 'error' && r[:error] == 'invalid_email')
  r = OH.run('type' => 'websearch', 'value' => 'x' * 301, 'consent' => true, 'authorized' => true)
  assert('oh_run_query_too_long', r[:status] == 'error' && r[:error] == 'query_too_long')
  r = OH.run('type' => 'person', 'value' => 'x' * 121, 'consent' => true, 'authorized' => true)
  assert('oh_run_name_too_long', r[:status] == 'error' && r[:error] == 'name_too_long')

  with_stub(OH, :sites, proc { [] }) do
    r = OH::Username.run('torvalds', {})
    assert('oh_username_no_sites_unavailable',
           r[:status] == 'unavailable' && r[:error] == 'no_sites_configured' && r[:checked] == 0, r.inspect)
    r = OH::Social.run('torvalds', {})
    assert('oh_social_no_sites_unavailable',
           r[:status] == 'unavailable' && r[:error] == 'no_social_sites', r.inspect)
  end

  r = OH::Websearch.run('')
  assert('oh_websearch_query_required', r[:status] == 'error' && r[:error] == 'query_required')
  candidates = OH::Websearch.derive_usernames('Linus Torvalds')
  assert('oh_websearch_derive_usernames',
         candidates.include?('linus.torvalds') && candidates.include?('linustorvalds') &&
           candidates.include?('ltorvalds') && candidates.uniq == candidates)

  OH.store('osint-test-id', { id: 'osint-test-id', status: 'ok', module: 'x' })
  OH.store('osint-test-err', { id: 'osint-test-err', status: 'error', module: 'x' })
  assert('oh_fetch_recent',
         OH.fetch('osint-test-id')[:status] == 'ok' && OH.fetch('missing-id').nil? &&
           OH.recent(10).any? { |x| x[:id] == 'osint-test-id' })
  rep = OH.reportable(50)
  assert('oh_reportable_excludes_blocked',
         rep.any? { |x| x[:id] == 'osint-test-id' } &&
           rep.none? { |x| x[:id] == 'osint-test-err' }, rep.map { |x| x[:id] }.inspect)

  # ── Rapor bölümleri: string/symbol anahtar uyumu ─────────────────────
  rb = NetworkAnalyzer::ReportBuilder.new({
    osinthunter: [{ module: 'domain', input: 'example.com', status: 'ok', elapsed_ms: 12.5,
                     observations: ['A: 93.184.216.34', 'MX: mail.example.com'] }],
    evidence: { osint: [{ source: 'osint/exposure', target: '1.1.1.1', status: 'completed',
                          recorded_at: '2026-01-01T00:00:00Z',
                          data: { status: 'completed', ip: '1.1.1.1', note: 'gerçek yanıt' } }] }
  })
  sec_osint = rb.send(:s_osint)
  sec_hunter = rb.send(:s_osinthunter)
  assert('report_s_osint_renders_evidence',
         sec_osint.include?('osint/exposure') && sec_osint.include?('1.1.1.1') &&
           sec_osint.include?('completed'), sec_osint[0, 300])
  assert('report_s_osinthunter_renders_result',
         sec_hunter.include?('domain') && sec_hunter.include?('example.com') &&
           sec_hunter.include?('ok') && sec_hunter.include?('A: 93.184.216.34'), sec_hunter[0, 300])
  assert('report_s_osint_empty_is_explicit',
         NetworkAnalyzer::ReportBuilder.new({}).send(:s_osint).include?('OSINT sorgu kaydı yok'))
end

puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
