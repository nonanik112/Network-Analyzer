# lib/network_analyzer/impact_verification.rb
# Etki Doğrulama (Impact Verification) motoru.
#
# Gerçek PoC: yetkili hedefe GERÇEK HTTP isteği gönderir, GERÇEK yanıtı kanıt
# olarak kaydeder. Yıkıcı değildir: veri silmez, servis durdurmaz, kalıcı kod
# yerleştirmez, kendini kopyalamaz. Uydurma/simüle sonuç üretmez; yanıt yoksa
# verified:false döner.
#
# Her çalıştırma ImpactAuthorization (açık onay) ve AuthzScope (kapsam) kapılarından
# geçmelidir; bu kontroller çağıran (dashboard_server.rb) tarafından yapılır.

require 'net/http'
require 'openssl'
require 'uri'
require 'json'
require 'securerandom'
require 'digest'
require 'base64'
require 'timeout'
require 'time'

module NetworkAnalyzer
  module ImpactVerification
    SUPPORTED = %w[marker_reflection http_basic file_disclosure].freeze
    HEADER_ALLOW = %w[content-type server location content-length x-powered-by www-authenticate].freeze

    class << self
      def supported
        SUPPORTED.dup
      end

      def run(type:, target:, port:, path:, ssl: false, method: 'GET', params: {}, inject_param: nil,
              template: nil, cleanup_template: nil, marker: nil,
              username: nil, password: nil, file_path: nil, expected_sha256: nil,
              timeout: 3, cancelled: nil, on_event: nil)
        type = type.to_s
        unless SUPPORTED.include?(type)
          return { type: type, verified: false, simulated: false, error: "unsupported_poc_type: #{type}" }
        end

        out = {
          type: type, target: target.to_s, port: port.to_i, path: path.to_s,
          ssl: !!ssl, verified: false, simulated: false,
          artifact_created_by_tool: false, proof: {},
          cleanup: { needed: false, performed: false },
          started_at: Time.now.utc.iso8601
        }

        case type
        when 'marker_reflection'
          run_marker(out, target: target, port: port, path: path, ssl: ssl, method: method,
                     params: params, inject_param: inject_param,
                     template: template, cleanup_template: cleanup_template,
                     marker: marker, timeout: timeout,
                     cancelled: cancelled, on_event: on_event)
        when 'http_basic'
          run_basic(out, target: target, port: port, path: path, ssl: ssl, method: method,
                    username: username, password: password, timeout: timeout,
                    cancelled: cancelled, on_event: on_event)
        when 'file_disclosure'
          run_file(out, target: target, port: port, path: path, ssl: ssl, method: method,
                   params: params, inject_param: inject_param, file_path: file_path,
                   expected_sha256: expected_sha256, timeout: timeout,
                   cancelled: cancelled, on_event: on_event)
        end
      rescue => e
        { type: type.to_s, verified: false, simulated: false,
          error: e.message.to_s[0, 200] }
      end

      private

      # Zararsız benzersiz işaretçi. Komut şablonu kullanıcı tarafından verilir;
      # varsayılanı yalnızca echo'dur (yazma/yıkma yok).
      def run_marker(out, target:, port:, path:, ssl:, method:, params:, inject_param:,
                     template:, cleanup_template:, marker:, timeout:, cancelled:, on_event:)
        marker = marker.to_s.empty? ? "NETANALYZER-POC-#{SecureRandom.hex(6)}" : marker.to_s
        param = inject_param.to_s.strip
        path_tpl = path.to_s.strip
        path_has_marker = path_tpl.include?('{MARKER}')
        return out.merge(error: 'inject_param_or_path_marker_required') if param.empty? && !path_has_marker

        baseline_path = path_has_marker ? path_tpl.gsub('{MARKER}', "BASELINE-#{SecureRandom.hex(3)}") : path_tpl
        injected_path = path_has_marker ? path_tpl.gsub('{MARKER}', marker) : path_tpl
        base = params.is_a?(Hash) ? params.dup : {}
        tpl = template.to_s.empty? ? 'echo {MARKER}' : template.to_s
        injection = tpl.include?('{MARKER}') ? tpl.gsub('{MARKER}', marker) : "#{tpl} #{marker}"

        baseline = nil
        injected = nil
        cleanup = out[:cleanup]

        begin
          on_event&.call({ stage: 'baseline', target: target.to_s, detail: 'Taban isteği gönderiliyor' })
          return out.merge(error: 'cancelled_before_request', proof: { marker: marker }) if cancelled&.call
          baseline = request(target, port, baseline_path, method: method, ssl: ssl, params: base, timeout: timeout)

          on_event&.call({ stage: 'injection', target: target.to_s, detail: 'İşaretçi gönderiliyor' })
          return out.merge(error: 'cancelled_before_injection', proof: { marker: marker, baseline: summary(baseline) }) if cancelled&.call
          injected_params = param.empty? ? base : base.merge(param => injection)
          injected = request(target, port, injected_path, method: method, ssl: ssl,
                             params: injected_params, timeout: timeout)

          body_hit = injected[:body].include?(marker)
          header_hit = injected[:headers].values.any? { |v| v.to_s.include?(marker) }
          baseline_hit = baseline[:body].include?(marker) ||
                         baseline[:headers].values.any? { |v| v.to_s.include?(marker) }
          verified = (body_hit || header_hit) && !baseline_hit

          out[:verified] = verified
          out[:proof] = {
            marker: marker,
            parameter: param.empty? ? nil : param,
            path_template: path_has_marker ? path_tpl : nil,
            template: tpl,
            baseline: summary(baseline),
            injected: summary(injected),
            marker_in_body: body_hit,
            marker_in_headers: header_hit,
            marker_in_baseline: baseline_hit,
            note: verified ? 'İşaretçi yalnızca enjeksiyon isteğinin gerçek yanıtında görüldü.' :
                             'İşaretçi gerçek yanıtta doğrulanamadı; başarı iddia edilmez.'
          }
        ensure
          # Hedef tarafında bir dosya oluştuysa kullanıcı verdiği temizlik şablonu
          # ile GERÇEK bir istekle temizlik deneriz. Araç kendisi dosya oluşturmaz.
          if !cleanup_template.to_s.strip.empty? && injected
            cleanup[:needed] = true
            begin
              on_event&.call({ stage: 'cleanup', target: target.to_s, detail: 'Temizlik isteği gönderiliyor' })
              ctpl = cleanup_template.to_s
              cval = ctpl.include?('{MARKER}') ? ctpl.gsub('{MARKER}', marker) : "#{ctpl} #{marker}"
              cleanup_params = param.empty? ? base : base.merge(param => cval)
              cres = request(target, port, injected_path, method: method, ssl: ssl, params: cleanup_params, timeout: timeout)
              cleanup[:performed] = true
              cleanup[:status] = cres[:status]
              cleanup[:body_sha256] = cres[:body_sha256]
              cleanup[:note] = 'Temizlik isteği gönderildi; uzak dosya silindimi yanıttan doğrulanamaz.'
            rescue => e
              cleanup[:error] = e.message.to_s[0, 160]
            end
          end
        end
        out
      end

      # Gerçek HTTP Basic denemesi. 2xx + gerçek yanıt gövdesi hash'i kanıttır.
      def run_basic(out, target:, port:, path:, ssl:, method:, username:, password:, timeout:, cancelled:, on_event:)
        user = username.to_s
        pass = password.to_s
        return out.merge(error: 'username_and_password_required') if user.empty? || pass.empty?

        on_event&.call({ stage: 'baseline', target: target.to_s, detail: 'Anonim yanıt alınıyor' })
        return out.merge(error: 'cancelled_before_request') if cancelled&.call
        anonymous = request(target, port, path, method: method, ssl: ssl, timeout: timeout)

        on_event&.call({ stage: 'authenticated', target: target.to_s, detail: 'Basic auth denemesi' })
        return out.merge(error: 'cancelled_before_injection', proof: { anonymous: summary(anonymous) }) if cancelled&.call
        auth = 'Basic ' + Base64.strict_encode64("#{user}:#{pass}")
        authed = request(target, port, path, method: method, ssl: ssl, headers: { 'Authorization' => auth }, timeout: timeout)

        verified = authed[:status].between?(200, 299)
        out[:verified] = verified
        out[:proof] = {
          username: user,
          anonymous: summary(anonymous),
          authenticated: summary(authed),
          note: verified ? "Gerçek Basic kimlik bilgisiyle 2xx alındı; yanıt gövdesi hash'i kanıt." :
                           '2xx alınamadı; erişim doğrulanmadı.'
        }
        out
      end

      # Gerçek dosya okuma PoC'u. Hash eşleşmesi veya bilinen imza doğrulama sağlar.
      def run_file(out, target:, port:, path:, ssl:, method:, params:, inject_param:,
                   file_path:, expected_sha256:, timeout:, cancelled:, on_event:)
        param = inject_param.to_s.strip
        fpath = file_path.to_s.strip
        return out.merge(error: 'inject_param_and_file_path_required') if param.empty? || fpath.empty?

        base = params.is_a?(Hash) ? params.dup : {}
        expected = expected_sha256.to_s.strip.downcase

        on_event&.call({ stage: 'baseline', target: target.to_s, detail: 'Taban isteği gönderiliyor' })
        return out.merge(error: 'cancelled_before_request') if cancelled&.call
        baseline = request(target, port, path, method: method, ssl: ssl, params: base, timeout: timeout)

        on_event&.call({ stage: 'file_read', target: target.to_s, detail: 'Dosya okuma isteği gönderiliyor' })
        return out.merge(error: 'cancelled_before_injection', proof: { baseline: summary(baseline) }) if cancelled&.call
        fetched = request(target, port, path, method: method, ssl: ssl, params: base.merge(param => fpath), timeout: timeout)

        actual = fetched[:body_sha256]
        hash_match = !expected.empty? && actual == expected
        signature = signature_hit(fetched[:body], fpath)
        verified = hash_match || signature

        out[:verified] = verified
        out[:proof] = {
          parameter: param, file_path: fpath,
          baseline: summary(baseline), fetched: summary(fetched),
          expected_sha256: expected.empty? ? nil : expected,
          actual_sha256: actual,
          signature: signature,
          note: verified ? 'Gerçek yanıt içeriği beklenen hash/imza ile eşleşti.' :
                           'İçerik doğrulanamadı; hash veya bilinen imza gerekir. Başarı iddia edilmez.'
        }
        out
      end

      def signature_hit(body, path)
        b = body.to_s
        case path.downcase
        when /win\.ini/ then (b.include?('[extensions]') || b.include?('16-bit app support')) ? 'windows_win_ini' : nil
        when /passwd/   then b.include?('root:x:0:0:') ? 'unix_etc_passwd' : nil
        when /boot\.ini/ then b.include?('[boot loader]') ? 'windows_boot_ini' : nil
        when /web\.config/ then b.include?('<configuration') ? 'aspnet_web_config' : nil
        else nil
        end
      end

      def request(host, port, path, method: 'GET', ssl: false, params: {}, headers: {}, timeout: 3)
        raw = path.to_s.strip
        raw = '/' if raw.empty?
        uri = URI.parse(raw.start_with?('/') ? raw : "/#{raw}")
        query = uri.query.to_s
        form = params.is_a?(Hash) ? params : {}
        extra = URI.encode_www_form(form)

        klass = case method.to_s.upcase
                when 'POST' then Net::HTTP::Post
                when 'PUT' then Net::HTTP::Put
                else Net::HTTP::Get
                end
        req = klass.new(query.empty? ? uri.path : "#{uri.path}?#{query}")
        if !extra.empty? && method.to_s.upcase != 'GET'
          req['Content-Type'] = 'application/x-www-form-urlencoded'
          req.body = extra
        end
        if method.to_s.upcase == 'GET' && !extra.empty?
          req.path = "#{uri.path}?#{([query, extra].reject(&:empty?).join('&'))}"
        end
        headers.each { |k, v| req[k.to_s] = v.to_s }

        http = Net::HTTP.new(host.to_s, port.to_i)
        http.use_ssl = !!ssl
        http.verify_mode = OpenSSL::SSL::VERIFY_NONE
        http.open_timeout = timeout.to_i
        http.read_timeout = timeout.to_i

        res = Timeout.timeout(timeout.to_i + 2) { http.start { |h| h.request(req) } }
        hdrs = {}
        res.each_header do |k, v|
          hdrs[k.downcase] = v.to_s[0, 300] if HEADER_ALLOW.include?(k.downcase)
        end
        body = res.body.to_s
        {
          status: res.code.to_i,
          body: body,
          body_sha256: Digest::SHA256.hexdigest(body),
          body_excerpt: body.to_s[0, 300].gsub(/[\x00-\x08\x0B\x0C\x0E-\x1F]/, ' '),
          headers: hdrs
        }
      end

      def summary(resp)
        {
          status: resp[:status],
          body_sha256: resp[:body_sha256],
          body_excerpt: resp[:body_excerpt],
          headers: resp[:headers]
        }
      end
    end
  end
end
