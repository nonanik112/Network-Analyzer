# test/mfa_audit_test.rb
# 2FA/MFA defansif denetim modülünün çevrimdışı birim testleri.
# Ağ isteği atılmaz; RFC 4226/6238 vektörleri, otpauth ayrıştırma,
# secret redaksiyonu, bulgular/skor ve giriş doğrulaması sınanır.
require 'json'
require 'time'
require_relative '../lib/network_analyzer/mfa_auditor'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

MFA = NetworkAnalyzer::MfaAuditor
STRONG_SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP' # 32 Base32 char = 20 bayt
STRONG_SECRET_BYTES = MFA.base32_decode(STRONG_SECRET)

# ── Base32 ────────────────────────────────────────────────────────────
assert('base32_decode_foo', MFA.base32_decode('MZXW6===') == 'foo')
assert('base32_decode_lowercase_spaces', MFA.base32_decode('mzxw 6===') == 'foo')
assert('base32_decode_dashes', MFA.base32_decode('MZ-XW6') == 'foo')
assert('base32_decode_strong_bytes', STRONG_SECRET_BYTES.is_a?(String) && STRONG_SECRET_BYTES.bytesize == 20,
       "bytes=#{STRONG_SECRET_BYTES&.bytesize}")
assert('base32_decode_invalid_chars', MFA.base32_decode('1BAD').nil?)
assert('base32_decode_empty', MFA.base32_decode('').nil? && MFA.base32_decode(nil).nil?)
assert('base32_decode_invalid_length', MFA.base32_decode('A').nil? && MFA.base32_decode('ABC').nil?)

# ── RFC 4226 / RFC 6238 ──────────────────────────────────────────────
st = MFA.self_test
assert('self_test_all_pass', st[:status] == 'ok' && st[:passed] == 9 && st[:failed] == 0 &&
       st[:simulated] == false, "passed=#{st[:passed]} failed=#{st[:failed]}")
assert('self_test_vectors_marked_pass', st[:vectors].all? { |v| v[:pass] == true } && st[:vectors].length == 9)
assert('hotp_rfc_vector_0', MFA.hotp('12345678901234567890', 0) == '755224')
assert('hotp_rfc_vector_9', MFA.hotp('12345678901234567890', 9) == '520489')
assert('totp_rfc_sha1_59', MFA.totp('12345678901234567890', time: 59, digits: 8) == '94287082')
assert('hotp_invalid_algorithm',
       (begin; MFA.hotp('x', 0, algorithm: 'MD5'); false; rescue ArgumentError; true; end))

# ── otpauth ayrıştırma ────────────────────────────────────────────────
uri = 'otpauth://totp/Ornek%20Sirket:own%40example.test?secret=JBSWY3DPEHPK3PXP&issuer=Ornek%20Sirket&algorithm=SHA256&digits=8&period=60'
p = MFA.parse_otpauth(uri)
assert('parse_otpauth_ok', p[:ok] == true && p[:secret] == 'JBSWY3DPEHPK3PXP' && p[:algorithm] == 'SHA256' &&
       p[:digits] == '8' && p[:period] == '60' && p[:issuer] == 'Ornek Sirket' && p[:account] == 'own@example.test',
       p.reject { |k, _| k == :secret }.inspect)
p = MFA.parse_otpauth('otpauth://totp/account-only?secret=JBSWY3DPEHPK3PXP&issuer=Fallback')
assert('parse_otpauth_issuer_param_fallback', p[:ok] && p[:issuer] == 'Fallback' && p[:account] == 'account-only')
assert('parse_otpauth_bad_scheme', MFA.parse_otpauth('https://example.com')[:reason] == 'invalid_otpauth_uri')
assert('parse_otpauth_bad_type', MFA.parse_otpauth('otpauth://hotp/x?secret=AAAA')[:reason] == 'unsupported_otp_type')
assert('parse_otpauth_uri_too_long', MFA.parse_otpauth('otpauth://totp/x?secret=' + 'A' * 5000)[:reason] == 'uri_too_long')
assert('parse_otpauth_empty', MFA.parse_otpauth('')[:ok] == false)

# ── Giriş doğrulama hataları ─────────────────────────────────────────
r = MFA.audit({})
assert('audit_missing_secret', r[:status] == 'error' && r[:reason] == 'missing_secret' &&
       r[:defensive_only] == true && r[:simulated] == false, r.inspect)
r = MFA.audit({ 'secret' => '1BAD!' })
assert('audit_invalid_secret', r[:status] == 'error' && r[:reason] == 'invalid_secret' &&
       !JSON.generate(r).include?('1BAD!'), r.inspect)
r = MFA.audit({ 'secret' => 'AAAAAAAA' })
assert('audit_secret_too_short', r[:status] == 'error' && r[:reason] == 'secret_too_short' && r[:secret_bits] == 40,
       r.inspect)
r = MFA.audit({ 'secret' => STRONG_SECRET, 'algorithm' => 'MD5' })
assert('audit_unsupported_algorithm', r[:reason] == 'unsupported_algorithm')
r = MFA.audit({ 'secret' => STRONG_SECRET, 'digits' => 9 })
assert('audit_invalid_digits', r[:reason] == 'invalid_digits')
r = MFA.audit({ 'secret' => STRONG_SECRET, 'digits' => 'abc' })
assert('audit_invalid_digits_text', r[:reason] == 'invalid_digits')
r = MFA.audit({ 'secret' => STRONG_SECRET, 'period' => 5 })
assert('audit_invalid_period', r[:reason] == 'invalid_period')
r = MFA.audit({ 'secret' => STRONG_SECRET, 'period' => 999 })
assert('audit_invalid_period_large', r[:reason] == 'invalid_period')
r = MFA.audit({ 'secret' => STRONG_SECRET, 'code' => '12345' })
assert('audit_invalid_code_format', r[:reason] == 'invalid_code_format')
r = MFA.audit({ 'secret' => STRONG_SECRET, 'code' => 'abcdef' })
assert('audit_invalid_code_format_alpha', r[:reason] == 'invalid_code_format')
r = MFA.audit({ 'otpauth_uri' => 'https://evil.example' })
assert('audit_invalid_otpauth_uri', r[:reason] == 'invalid_otpauth_uri')
r = MFA.audit({ 'otpauth_uri' => "otpauth://totp/x?secret=#{STRONG_SECRET}&issuer=I&algorithm=SHA1\nalg",
              'secret' => STRONG_SECRET })
assert('audit_control_char_secret_rejected', r[:status] == 'error', r.inspect)
r = MFA.audit({ 'secret' => STRONG_SECRET[0, 20] + "\r" + STRONG_SECRET[20..] })
assert('audit_crlf_secret_rejected', r[:status] == 'error', r.inspect)

# ── Sağlıklı yapılandırma denetimi ───────────────────────────────────
fixed = 1_700_000_000
r = MFA.audit({
  'secret' => STRONG_SECRET, 'algorithm' => 'SHA256', 'digits' => 8, 'period' => 30,
  'issuer' => 'Kendi Sirketim', 'account' => 'own@example.test'
}, time: fixed)
assert('audit_completed', r[:status] == 'completed' && r[:defensive_only] == true && r[:simulated] == false &&
       r[:secret_redacted] == true, r.inspect)
assert('audit_strong_metrics', r[:secret_bits] == 160 && r[:secret_bytes] == 20 &&
       r[:estimated_entropy_bits].is_a?(Numeric) && r[:code_checked] == false &&
       r[:code_verified].nil? && r[:code_offset].nil?, r.slice(:secret_bits, :estimated_entropy_bits).inspect)
ids = r[:findings].map { |f| f[:id] }
assert('audit_strong_no_high_findings',
       !ids.include?('secret_below_recommended') && !ids.include?('low_entropy_secret') &&
       !ids.include?('legacy_algorithm_sha1') && !ids.include?('six_digit_code') &&
       !ids.include?('issuer_missing') && !ids.include?('account_label_missing'), ids.inspect)
assert('audit_score_grade', r[:score].is_a?(Integer) && r[:score].between?(0, 100) && r[:grade] =~ /\A[A-F]\z/ &&
       r[:finding_count] == r[:findings].length && r[:observations].length == 3)
json = JSON.generate(r)
assert('audit_secret_not_in_output', !json.include?(STRONG_SECRET) &&
       !json.b.include?(STRONG_SECRET_BYTES))

# ── Zayıf secret / politika bulguları ────────────────────────────────
r = MFA.audit({ 'secret' => 'JBSWY3DPEHPK3PXP', 'algorithm' => 'SHA1', 'digits' => 6, 'period' => 90 }, time: fixed)
ids = r[:findings].map { |f| [f[:id], f[:severity]] }
assert('audit_weak_secret_findings',
       ids.include?(['secret_below_recommended', 'high']) &&
       ids.include?(['legacy_algorithm_sha1', 'low']) &&
       ids.include?(['six_digit_code', 'info']) &&
       ids.include?(['nonstandard_period', 'medium']) &&
       ids.include?(['issuer_missing', 'low']) &&
       ids.include?(['account_label_missing', 'low']),
       ids.inspect)
assert('audit_weak_secret_score', r[:score] < 100 && r[:secret_bits] == 80)
r = MFA.audit({ 'secret' => 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 'algorithm' => 'SHA1' }, time: fixed)
ids = r[:findings].map { |f| f[:id] }
assert('audit_low_entropy_detected',
       ids.include?('low_entropy_secret') && r[:unique_bytes] == 1 && r[:estimated_entropy_bits] == 0.0,
       r.slice(:unique_bytes, :estimated_entropy_bits).inspect)
r = MFA.audit({ 'secret' => STRONG_SECRET[0, 26], 'issuer' => 'I', 'account' => 'a' }, time: fixed)
assert('audit_medium_short_secret',
       r[:findings].any? { |f| f[:id] == 'secret_below_recommended' && f[:severity] == 'medium' },
       r[:findings].inspect)

# ── otpauth üzerinden denetim ────────────────────────────────────────
r = MFA.audit({ 'otpauth_uri' => uri, 'code' => '00000000' }, time: fixed)
assert('audit_from_otpauth',
       r[:status] == 'completed' && r[:issuer] == 'Ornek Sirket' && r[:account] == 'own@example.test' &&
       r[:algorithm] == 'SHA256' && r[:digits] == 8 && r[:period] == 60 && r[:code_checked] == true,
       r.slice(:issuer, :account, :algorithm, :digits, :period).inspect)

# ── Kod doğrulama (±1 pencere) ve redaksiyon ─────────────────────────
secret_bytes = MFA.base32_decode(STRONG_SECRET)
code_now = MFA.totp(secret_bytes, time: fixed, period: 30, digits: 6, algorithm: 'SHA1')
r = MFA.audit({ 'secret' => STRONG_SECRET, 'code' => code_now, 'issuer' => 'I', 'account' => 'a' }, time: fixed)
assert('audit_code_verified_current',
       r[:status] == 'completed' && r[:code_checked] == true && r[:code_verified] == true && r[:code_offset] == 0 &&
       r[:checks_window] == 3, r.slice(:code_verified, :code_offset).inspect)
assert('audit_code_not_in_output', !JSON.generate(r).include?(code_now) || code_now == '000000')
r = MFA.audit({ 'secret' => STRONG_SECRET, 'code' => code_now, 'issuer' => 'I', 'account' => 'a' }, time: fixed + 30)
assert('audit_code_verified_plus1', r[:code_verified] == true && r[:code_offset] == -1,
       r.slice(:code_verified, :code_offset).inspect)
r = MFA.audit({ 'secret' => STRONG_SECRET, 'code' => code_now, 'issuer' => 'I', 'account' => 'a' }, time: fixed - 30)
assert('audit_code_verified_minus1', r[:code_verified] == true && r[:code_offset] == 1,
       r.slice(:code_verified, :code_offset).inspect)
wrong = code_now == '000000' ? '111111' : '000000'
r = MFA.audit({ 'secret' => STRONG_SECRET, 'code' => wrong, 'issuer' => 'I', 'account' => 'a' }, time: fixed + 90)
assert('audit_code_mismatch',
       r[:code_checked] == true && r[:code_verified] == false && r[:code_offset].nil? &&
       r[:findings].any? { |f| f[:id] == 'code_mismatch' && f[:severity] == 'medium' },
       r.slice(:code_verified, :code_offset).inspect)
assert('audit_code_mismatch_no_leak', !JSON.generate(r).include?(wrong))

# ── Durum ve oynatma kitabı ──────────────────────────────────────────
st = MFA.status
assert('status_ok', st[:status] == 'ok' && st[:defensive_only] == true && st[:simulated] == false &&
       st[:self_test][:passed] == 9 && st[:self_test][:failed] == 0 &&
       st[:algorithms] == %w[SHA1 SHA256 SHA512] && st[:digits] == [6, 7, 8], st.inspect)
pb = MFA.playbook
assert('playbook_items', pb[:status] == 'ok' && pb[:defensive_only] == true && pb[:items].length == 10 &&
       pb[:items].all? { |i| i[:id] && i[:title] && i[:detail] })

puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
