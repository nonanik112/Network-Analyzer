# lib/network_analyzer/mfa_auditor.rb
#
# 2FA / MFA güvenlik denetimi (yalnızca defansif).
# - Kullanıcının KENDİ hesabına ait TOTP secret / otpauth URI yapılandırmasını
#   inceler: Base32 çözümü, secret gücü/entropisi, algoritma, hane sayısı,
#   periyot, issuer/account etiketi, isteğe bağlı tek seferlik kod doğrulama.
# - RFC 4226/6238 test vektörleriyle TOTP uygulamasını kendi kendine doğrular.
# - Üçüncü kişi hesaplarına saldırı, kimlik bilgisi toplama, brute-force veya
#   oturum ele geçirme işlevi YOKTUR. Secret/code hiçbir zaman yanıta, log'a
#   veya rapora yazılmaz (yalnızca türetilmiş ölçümler döner).
# - Ağa çıkmaz; tüm hesaplama yereldir.

require 'openssl'
require 'uri'
require 'time'

module NetworkAnalyzer
  module MfaAuditor
    BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
    ALGORITHMS = {
      'SHA1' => 'sha1',
      'SHA256' => 'sha256',
      'SHA512' => 'sha512'
    }.freeze
    DEFAULT_DIGITS = 6
    DEFAULT_PERIOD = 30
    MAX_SECRET_CHARS = 1024
    MAX_URI_CHARS = 4096
    MIN_SECRET_BYTES = 10 # 80 bit altı kabul edilmez: pratikte kırılabilir
    RECOMMENDED_SECRET_BYTES = 20 # RFC 4226 önerisi: 160 bit

    PLAYBOOK = [
      {
        id: 'phishing_resistant',
        title: 'Phishing\'e dayanıklı birincil faktör kullanın',
        detail: 'FIDO2/WebAuthn güvenlik anahtarı veya passkey birincil yöntem olmalı; TOTP yedek, SMS/e-posta OTP en son çare olmalıdır.'
      },
      {
        id: 'secret_strength',
        title: 'TOTP secret en az 160 bit rastgele olmalı',
        detail: 'Base32 ile en az 32 karakter (20 bayt) rastgele secret kullanın. Kısa veya tahmin edilebilir secret\'lar brute-force ile bulunabilir.'
      },
      {
        id: 'totp_parameters',
        title: 'TOTP parametrelerini güncel tutun',
        detail: 'SHA-256/SHA-512, 6-8 hane, 30 saniye periyot önerilir. SHA-1 ve 6 hane hâlâ yaygın olsa da yeni kurulumda güçlü seçenekler tercih edilmelidir.'
      },
      {
        id: 'replay_protection',
        title: 'Kod tekrarını (replay) engelleyin',
        detail: 'Sunucu tarafında kullanılmış TOTP kodlarını pencere süresi boyunca reddedin; aynı kodun ikinci kez kabul edilmemesi gerekir.'
      },
      {
        id: 'rate_limit',
        title: 'Doğrulama denemelerini sınırlayın',
        detail: 'Hesap bazlı hız sınırı, artan gecikme ve kilitleme uygulayın; hata yanıtları hesabın var olup olmadığını sızdırmamalıdır.'
      },
      {
        id: 'recovery_codes',
        title: 'Kurtarma kodlarını güvenli saklayın',
        detail: 'Tek kullanımlık, yüksek entropili kurtarma kodları üretin; hash\'leyerek saklayın ve kullanımda geçersiz kılın. Kurtarma akışı 2FA\'yı baypas etmemelidir.'
      },
      {
        id: 'reset_flow',
        title: 'Hesap kurtarma / sıfırlama akışını denetleyin',
        detail: 'E-posta veya SMS ile 2FA sıfırlama, saldırganın hesabı devralmasının en yaygın yoludur. Sıfırlama için yeniden kimlik doğrulama ve bildirim zorunlu olmalıdır.'
      },
      {
        id: 'secret_storage',
        title: 'Secret\'ları log\'larda ve ekran görüntülerinde tutmayın',
        detail: 'QR kod, otpauth URI ve yedek secret\'lar yalnızca kullanıcı cihazında/donanım anahtarında tutulmalı; uygulama log\'larına ve ekran paylaşımlarına girmemelidir.'
      },
      {
        id: 'clock_sync',
        title: 'Saat senkronizasyonunu doğrulayın',
        detail: 'Sunucu ve istemci saatleri NTP ile senkron olmalıdır. Ofset ±1 periyottan büyükse kullanıcılar kilitlenebilir.'
      },
      {
        id: 'session_security',
        title: 'Oturum ve cihaz güvenliğini birlikte değerlendirin',
        detail: '2FA tek başına yeterli değildir: oturum çerezlerini HttpOnly/Secure/SameSite yapın, yeni cihaz bildirimi ve şüpheli oturum sonlandırma ekleyin.'
      }
    ].freeze

    class << self
      # TOTP secret'ını (Base32) ikili veriye çevirir. Geçersizse nil.
      def base32_decode(input)
        clean = input.to_s.upcase.gsub(/[\s\-]/, '').sub(/=+\z/, '')
        return nil if clean.empty? || !clean.match?(/\A[A-Z2-7]+\z/)
        return nil if [1, 3, 6].include?(clean.length % 8)
        bits = clean.each_char.map { |c| BASE32_ALPHABET.index(c).to_s(2).rjust(5, '0') }.join
        bytes = []
        (0...(bits.length / 8)).each { |i| bytes << bits[i * 8, 8].to_i(2) }
        bytes.pack('C*')
      end

      def hotp(secret_bytes, counter, digits: DEFAULT_DIGITS, algorithm: 'SHA1')
        alg = ALGORITHMS[algorithm.to_s.upcase]
        raise ArgumentError, 'unsupported_algorithm' unless alg
        msg = [counter.to_i].pack('Q>')
        digest = OpenSSL::HMAC.digest(alg, secret_bytes, msg)
        offset = digest.getbyte(-1) & 0x0f
        code_int = ((digest.getbyte(offset) & 0x7f) << 24) |
                   (digest.getbyte(offset + 1) << 16) |
                   (digest.getbyte(offset + 2) << 8) |
                   digest.getbyte(offset + 3)
        (code_int % (10**digits.to_i)).to_s.rjust(digits.to_i, '0')
      end

      def totp(secret_bytes, time: Time.now.to_i, period: DEFAULT_PERIOD, digits: DEFAULT_DIGITS, algorithm: 'SHA1')
        hotp(secret_bytes, time.to_i / period.to_i, digits: digits, algorithm: algorithm)
      end

      # RFC 4226 (HOTP) ve RFC 6238 (TOTP) bilinen test vektörleri.
      # Yalnızca kod yolu doğruluğunu test eder; public test secret'larıdır.
      def self_test
        sha1_secret = '12345678901234567890'
        sha256_secret = '12345678901234567890123456789012'
        sha512_secret = '1234567890123456789012345678901234567890123456789012345678901234'
        vectors = [
          { name: 'rfc4226_hotp_0', algorithm: 'SHA1', digits: 6, counter: 0, secret: sha1_secret, expected: '755224' },
          { name: 'rfc4226_hotp_1', algorithm: 'SHA1', digits: 6, counter: 1, secret: sha1_secret, expected: '287082' },
          { name: 'rfc4226_hotp_9', algorithm: 'SHA1', digits: 6, counter: 9, secret: sha1_secret, expected: '520489' },
          { name: 'rfc6238_totp_sha1_59', algorithm: 'SHA1', digits: 8, time: 59, period: 30, secret: sha1_secret, expected: '94287082' },
          { name: 'rfc6238_totp_sha1_1111111109', algorithm: 'SHA1', digits: 8, time: 1_111_111_109, period: 30, secret: sha1_secret, expected: '07081804' },
          { name: 'rfc6238_totp_sha256_59', algorithm: 'SHA256', digits: 8, time: 59, period: 30, secret: sha256_secret, expected: '46119246' },
          { name: 'rfc6238_totp_sha256_1111111109', algorithm: 'SHA256', digits: 8, time: 1_111_111_109, period: 30, secret: sha256_secret, expected: '68084774' },
          { name: 'rfc6238_totp_sha512_59', algorithm: 'SHA512', digits: 8, time: 59, period: 30, secret: sha512_secret, expected: '90693936' },
          { name: 'rfc6238_totp_sha512_1111111109', algorithm: 'SHA512', digits: 8, time: 1_111_111_109, period: 30, secret: sha512_secret, expected: '25091201' }
        ]
        results = vectors.map do |v|
          actual = if v.key?(:counter)
                     hotp(v[:secret], v[:counter], digits: v[:digits], algorithm: v[:algorithm])
                   else
                     totp(v[:secret], time: v[:time], period: v[:period], digits: v[:digits], algorithm: v[:algorithm])
                   end
          { name: v[:name], expected: v[:expected], actual: actual, pass: actual == v[:expected] }
        end
        passed = results.count { |r| r[:pass] }
        {
          status: passed == results.length ? 'ok' : 'error',
          passed: passed,
          failed: results.length - passed,
          vectors: results,
          simulated: false
        }
      rescue => e
        { status: 'error', reason: 'self_test_exception', error: e.message.to_s[0, 160], passed: 0,
          failed: 1, vectors: [], simulated: false }
      end

      # otpauth://totp/Issuer:account?secret=...&issuer=...&algorithm=...&digits=...&period=...
      def parse_otpauth(uri)
        text = uri.to_s.strip
        return { ok: false, reason: 'uri_too_long' } if text.length > MAX_URI_CHARS
        parsed = begin
          URI.parse(text)
        rescue URI::InvalidURIError
          return { ok: false, reason: 'invalid_otpauth_uri' }
        end
        return { ok: false, reason: 'invalid_otpauth_uri' } unless parsed.scheme.to_s.downcase == 'otpauth'
        type = parsed.host.to_s.downcase
        return { ok: false, reason: 'unsupported_otp_type', detail: 'Yalnızca totp desteklenir' } unless type == 'totp'

        params = {}
        begin
          URI.decode_www_form(parsed.query.to_s).each { |k, v| params[k.to_s.downcase] = v }
        rescue ArgumentError
          return { ok: false, reason: 'invalid_otpauth_uri' }
        end
        label = parsed.path.to_s.sub(%r{\A/}, '')
        label = begin
          URI.decode_www_form_component(label)
        rescue ArgumentError
          label
        end
        label_issuer = nil
        label_account = label
        if label.include?(':')
          label_issuer, label_account = label.split(':', 2).map { |p| p.to_s.strip }
        end
        issuer = params['issuer'].to_s.strip
        issuer = label_issuer.to_s.strip if issuer.empty?
        {
          ok: true,
          secret: params['secret'].to_s.strip,
          algorithm: params['algorithm'].to_s.strip.upcase,
          digits: params['digits'].to_s.strip,
          period: params['period'].to_s.strip,
          issuer: issuer,
          account: label_account.to_s.strip,
          label: label
        }
      end

      # Defansif yapılandırma denetimi. Secret ve kod asla sonuca yazılmaz.
      def audit(input = {}, time: Time.now.to_i)
        data = input.is_a?(Hash) ? input : {}
        uri = (data['otpauth_uri'] || data[:otpauth_uri] || data['uri'] || data[:uri]).to_s.strip
        parsed = {}
        if !uri.empty?
          parsed = parse_otpauth(uri)
          return error(parsed[:reason], parsed[:detail]) unless parsed[:ok]
        end

        raw_secret = (parsed[:secret] || data['secret'] || data[:secret]).to_s.strip
        return error('missing_secret', 'Kendi hesabınıza ait TOTP secret veya otpauth URI gerekir') if raw_secret.empty?
        return error('secret_too_long') if raw_secret.length > MAX_SECRET_CHARS
        return error('invalid_secret', 'Secret Base32 (A-Z, 2-7) olmalıdır') if raw_secret.match?(/[\r\n]/)

        secret_bytes = base32_decode(raw_secret)
        return error('invalid_secret', 'Secret geçerli Base32 değil') unless secret_bytes
        if secret_bytes.bytesize < MIN_SECRET_BYTES
          return { status: 'error', reason: 'secret_too_short',
                   detail: "Secret en az #{MIN_SECRET_BYTES} bayt (#{MIN_SECRET_BYTES * 8} bit) olmalıdır",
                   secret_bits: secret_bytes.bytesize * 8, simulated: false, defensive_only: true }
        end

        algorithm = (parsed[:algorithm].to_s.empty? ? (data['algorithm'] || data[:algorithm]).to_s : parsed[:algorithm]).strip.upcase
        algorithm = 'SHA1' if algorithm.empty?
        return error('unsupported_algorithm', 'SHA1, SHA256 veya SHA512 desteklenir') unless ALGORITHMS.key?(algorithm)

        digits = parse_int(parsed[:digits].to_s.empty? ? (data['digits'] || data[:digits]) : parsed[:digits], DEFAULT_DIGITS)
        return error('invalid_digits', '6, 7 veya 8 hane desteklenir') unless [6, 7, 8].include?(digits)

        period = parse_int(parsed[:period].to_s.empty? ? (data['period'] || data[:period]) : parsed[:period], DEFAULT_PERIOD)
        return error('invalid_period', 'Periyot 15-120 saniye arasında olmalıdır') unless period.between?(15, 120)

        issuer = parsed[:issuer].to_s.empty? ? (data['issuer'] || data[:issuer]).to_s.strip : parsed[:issuer]
        account = parsed[:account].to_s.empty? ? (data['account'] || data[:account]).to_s.strip : parsed[:account]

        code = (data['code'] || data[:code]).to_s.strip
        code_checked = false
        code_verified = nil
        code_offset = nil
        if !code.empty?
          return error('invalid_code_format', "Kod #{digits} haneli sayı olmalıdır") unless code.match?(/\A\d+\z/) && code.length == digits
          code_checked = true
          [-1, 0, 1].each do |offset|
            candidate = totp(secret_bytes, time: time + (offset * period), period: period, digits: digits, algorithm: algorithm)
            if secure_compare(candidate, code)
              code_verified = true
              code_offset = offset
              break
            end
          end
          code_verified = false if code_verified.nil?
        end

        bytes = secret_bytes.bytes
        bits = bytes.length * 8
        counts = bytes.tally
        entropy_per_byte = counts.values.sum do |count|
          p = count.to_f / bytes.length
          -p * Math.log2(p)
        end
        estimated_entropy_bits = (entropy_per_byte * bytes.length).round(1)
        unique_bytes = counts.size

        findings = []
        if bytes.length < RECOMMENDED_SECRET_BYTES
          findings << finding('secret_below_recommended', bytes.length < 16 ? 'high' : 'medium',
                              "Secret #{bits} bit (#{bytes.length} bayt); RFC 4226 önerisi #{RECOMMENDED_SECRET_BYTES * 8} bit.",
                              'Yeni kurulumda en az 20 bayt (160 bit) rastgele secret kullanın.')
        end
        if unique_bytes <= 2 || estimated_entropy_bits < 48
          findings << finding('low_entropy_secret', 'high',
                              "Secret bayt çeşitliliği düşük (benzersiz bayt: #{unique_bytes}, entropi: #{estimated_entropy_bits} bit).",
                              'Sabit/tahmin edilebilir secret yerine kriptografik rastgele üretilmiş secret kullanın.')
        end
        if algorithm == 'SHA1'
          findings << finding('legacy_algorithm_sha1', 'low',
                              'SHA1 kullanılıyor; RFC 6238 ile uyumlu ancak daha güçlü seçenek mevcut.',
                              'Authenticator ve sunucu destekliyorsa SHA256 veya SHA512 kullanın.')
        end
        if digits == 6
          findings << finding('six_digit_code', 'info',
                              '6 haneli kod kullanılıyor (standart).',
                              'Destekleniyorsa 8 haneli kod arama uzayını 100 kat artırır.')
        end
        if period != 30
          findings << finding('nonstandard_period', period > 60 ? 'medium' : 'low',
                              "Periyot #{period} saniye (standart 30).",
                              period > 60 ? 'Uzun pencere kodu daha uzun süre geçerli kılar; 30 saniye önerilir.' : 'İstemci/sunucu uyumluluğunu doğrulayın.')
        end
        if issuer.empty?
          findings << finding('issuer_missing', 'low',
                              'Issuer etiketi yok; kullanıcı farklı hesapları karıştırabilir.',
                              'otpauth URI içinde issuer parametresi kullanın.')
        end
        if account.empty?
          findings << finding('account_label_missing', 'low',
                              'Hesap etiketi yok; hangi hesaba ait olduğu belirsiz.',
                              'otpauth URI etiketine hesap adını ekleyin.')
        end
        if code_checked && !code_verified
          findings << finding('code_mismatch', 'medium',
                              'Girilen kod ±1 periyot penceresinde eşleşmedi (yanlış secret, saat kayması veya yanlış kod).',
                              'Cihaz saatini NTP ile senkronize edin ve kodu yeni pencerede tekrar deneyin.')
        end

        weight = { 'high' => 30, 'medium' => 15, 'low' => 5, 'info' => 0 }
        score = [100 - findings.sum { |f| weight[f[:severity]] || 0 }, 0].max
        grade = grade_for(score)

        {
          status: 'completed',
          defensive_only: true,
          simulated: false,
          secret_redacted: true,
          issuer: truncate_text(issuer, 120),
          account: truncate_text(account, 120),
          algorithm: algorithm,
          digits: digits,
          period: period,
          secret_bits: bits,
          secret_bytes: bytes.length,
          unique_bytes: unique_bytes,
          estimated_entropy_bits: estimated_entropy_bits,
          code_checked: code_checked,
          code_verified: code_verified,
          code_offset: code_offset,
          checks_window: code_checked ? 3 : 0,
          findings: findings,
          finding_count: findings.length,
          score: score,
          grade: grade,
          observations: [
            "Secret gücü: #{bits} bit, #{bytes.length} bayt, tahmini entropi #{estimated_entropy_bits} bit",
            "Politika: #{algorithm}, #{digits} hane, #{period} sn",
            (code_checked ? "Kod doğrulaması: #{code_verified ? 'eşleşti' : 'eşleşmedi'}" : 'Kod doğrulaması yapılmadı')
          ],
          note: 'Bu skor hijyen göstergesidir; güvenlik garantisi değildir. Secret ve kod kaydedilmez.',
          audited_at: Time.at(time).utc.iso8601
        }
      rescue => e
        error('audit_failed', e.message.to_s[0, 160])
      end

      def status
        self_test_result = self_test
        {
          status: 'ok',
          defensive_only: true,
          simulated: false,
          algorithms: ALGORITHMS.keys,
          digits: [6, 7, 8],
          period_min: 15,
          period_max: 120,
          recommended_secret_bytes: RECOMMENDED_SECRET_BYTES,
          min_secret_bytes: MIN_SECRET_BYTES,
          self_test: {
            status: self_test_result[:status],
            passed: self_test_result[:passed],
            failed: self_test_result[:failed]
          },
          playbook_items: PLAYBOOK.length,
          note: 'Yalnızca kendi hesabınızın TOTP yapılandırmasını denetler. Secret/kod saklanmaz; üçüncü kişi hesaplarına saldırı veya brute-force yoktur.'
        }
      end

      def playbook
        { status: 'ok', defensive_only: true, items: PLAYBOOK, simulated: false }
      end

      private

      def parse_int(value, default)
        text = value.to_s.strip
        return default if text.empty?
        return nil unless text.match?(/\A\d+\z/)
        text.to_i
      end

      def finding(id, severity, detail, recommendation)
        { id: id, severity: severity, detail: detail, recommendation: recommendation }
      end

      def grade_for(score)
        case score
        when 90..100 then 'A'
        when 80...90 then 'B'
        when 70...80 then 'C'
        when 60...70 then 'D'
        else 'F'
        end
      end

      def truncate_text(value, max)
        value.to_s.gsub(/[\r\n\t]/, ' ').strip[0, max].to_s
      end

      def secure_compare(a, b)
        return false unless a.is_a?(String) && b.is_a?(String) && a.bytesize == b.bytesize
        result = 0
        a.bytes.zip(b.bytes) { |x, y| result |= x ^ y }
        result.zero?
      end

      def error(reason, detail = nil)
        out = { status: 'error', reason: reason.to_s, simulated: false, defensive_only: true, secret_redacted: true }
        out[:detail] = detail.to_s[0, 200] if detail && !detail.to_s.empty?
        out
      end
    end
  end
end
