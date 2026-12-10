# lib/network_analyzer/web_posture.rb
#
# Web Posture — gerçek HTTP/TLS yanıtlarından web yapılandırma duruşu.
#
# SINIRLAR:
#   - Yalnızca yetkili hedeflerde kullanılır; yetki/onay kapısı çağıran
#     katmandadır (dashboard).
#   - Yalnızca HTTP GET, OPTIONS ve TRACE istekleri yapılır. Yazma, form
#     gönderme, kimlik denemesi veya tarayıcı betiği çalıştırma yoktur.
#   - Her gözlem gerçek bir yanıttan gelir; yanıt yoksa unavailable/error
#     döner, sahte başlık/skor üretilmez.
#   - Skor bir duruş göstergesidir; "uyumlu/güvenli" hükmü değildir.

require 'net/http'
require 'uri'
require 'openssl'
require 'socket'
require 'timeout'
require 'time'

module NetworkAnalyzer
  module WebPosture
    module_function

    MAX_REDIRECTS = 3
    MAX_BODY = 64 * 1024
    DEFAULT_UA = 'Mozilla/5.0 (compatible; NetAnalyzer-WebPosture/1.0; +local)'.freeze

    SECURITY_HEADERS = {
      'strict-transport-security' => { severity: 'medium', label: 'HSTS' },
      'content-security-policy' => { severity: 'medium', label: 'CSP' },
      'x-content-type-options' => { severity: 'low', label: 'X-Content-Type-Options' },
      'referrer-policy' => { severity: 'low', label: 'Referrer-Policy' },
      'permissions-policy' => { severity: 'info', label: 'Permissions-Policy' }
    }.freeze

    def audit(target, port: nil, path: '/', timeout: 8)
      host, scheme, explicit_port = normalize_target(target)
      return error('target_required') if host.nil?

      port = (port || explicit_port || (scheme == 'https' ? 443 : 80)).to_i
      scheme = 'https' if port == 443
      scheme = 'http' if port == 80
      started = Time.now
      url = build_url(scheme, host, port, path)

      page = http_get(url, timeout: timeout)
      if page[:ok]
        final_scheme = URI(page[:final_url]).scheme.to_s
      elsif scheme == 'https' && page[:error]
        # HTTPS denemesi başarısızsa HTTP'yi de dene; sonuç yine gerçektir.
        # Standart portta 80'e, açıkça verilen özel portta aynı porta düşer.
        alt_port = explicit_port && port != 443 ? port : 80
        alt_url = build_url('http', host, alt_port, path)
        alt = http_get(alt_url, timeout: timeout)
        if alt[:ok]
          page = alt
          scheme = 'http'
          port = alt_port
          url = alt_url
          final_scheme = 'http'
        end
      end

      unless page[:ok]
        return sanitize(
          status: 'unavailable', simulated: false, target: host, url: url,
          reason: page[:error] || 'no_response',
          elapsed_ms: ((Time.now - started) * 1000).round(1),
          note: 'HTTP yanıtı alınamadı; başlık/skor üretilmedi.'
        )
      end

      final_url = page[:final_url] || url
      final_scheme ||= URI(final_url).scheme.to_s
      final_port = URI(final_url).port
      headers = page[:headers] || {}
      status_code = page[:status]

      tls = if final_scheme == 'https'
              tls_report(host, final_port, timeout: timeout)
            else
              { enabled: false, note: 'Son URL HTTP; TLS el sıkışması yapılmadı.' }
            end

      methods = begin
        if defined?(NetworkAnalyzer::DeepProbes)
          NetworkAnalyzer::DeepProbes.http_methods(host, final_port, ssl: final_scheme == 'https', timeout: timeout)
        else
          { verified: false, error: 'deep_probes_unavailable' }
        end
      end

      security = security_headers(headers)
      cookies = parse_cookies(page[:set_cookie])
      cors = cors_posture(headers)
      observations = build_observations(security, cookies, cors, methods, tls, final_scheme, headers)
      score = score_of(observations)

      sanitize(
        status: 'completed', simulated: false, target: host, url: url,
        final_url: final_url, http_status: status_code,
        scheme: final_scheme, port: final_port,
        redirects: page[:redirects],
        elapsed_ms: ((Time.now - started) * 1000).round(1),
        headers: security,
        cookies: cookies,
        cors: cors,
        methods: {
          verified: methods[:verified] == true,
          allowed: Array(methods[:methods]),
          trace_enabled: methods[:evidence].is_a?(Hash) && methods[:evidence][:trace_status].to_i.between?(200, 299),
          options_status: methods.dig(:evidence, :options_status),
          trace_status: methods.dig(:evidence, :trace_status),
          error: methods[:error]
        },
        tls: tls,
        observations: observations,
        summary: {
          score: score,
          grade: grade_of(score),
          high: observations.count { |o| o[:severity] == 'high' },
          medium: observations.count { |o| o[:severity] == 'medium' },
          low: observations.count { |o| o[:severity] == 'low' },
          info: observations.count { |o| o[:severity] == 'info' }
        },
        note: 'Skor yalnızca gözlenen başlık/TLS/CORS durumundan türetilir; ' \
              'uygulama bağlamı ve tarayıcı davranışı ayrıca değerlendirilmelidir.'
      )
    rescue StandardError => e
      error("#{e.class}: #{safe_text(e.message, 180)}")
    end

    # ---------------------------------------------------------------- target
    def normalize_target(value)
      raw = value.to_s.strip
      return [nil, nil, nil] if raw.empty? || raw.bytesize > 2048

      raw = "https://#{raw}" unless raw.match?(%r{\Ahttps?://}i)
      uri = URI(raw)
      host = uri.host.to_s
      return [nil, nil, nil] if host.empty?
      return [nil, nil, nil] unless host.match?(/\A[A-Za-z0-9:.\-\[\]]+\z/)

      scheme = uri.scheme.to_s.downcase
      explicit_port = uri.port
      [host, %w[http https].include?(scheme) ? scheme : 'https', explicit_port]
    rescue StandardError
      [nil, nil, nil]
    end

    def build_url(scheme, host, port, path)
      p = path.to_s.strip
      p = '/' if p.empty?
      p = "/#{p}" unless p.start_with?('/')
      default = (scheme == 'https' && port.to_i == 443) || (scheme == 'http' && port.to_i == 80)
      authority = default ? host : "#{host}:#{port}"
      "#{scheme}://#{authority}#{p}"
    end

    # ------------------------------------------------------------------ http
    def http_get(url, timeout: 8)
      redirects = []
      current = url
      MAX_REDIRECTS.times do
        uri = URI(current)
        return { ok: false, error: 'unsupported_scheme', url: current } unless %w[http https].include?(uri.scheme)

        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = uri.scheme == 'https'
        http.verify_mode = OpenSSL::SSL::VERIFY_NONE
        http.open_timeout = [timeout, 10].min
        http.read_timeout = timeout
        http.ssl_timeout = timeout if http.respond_to?(:ssl_timeout=)

        req = Net::HTTP::Get.new(uri.request_uri)
        req['User-Agent'] = DEFAULT_UA
        req['Accept'] = 'text/html,application/xhtml+xml,*/*;q=0.8'
        res = http.request(req)
        location = res['location'].to_s
        if res.is_a?(Net::HTTPRedirection) && !location.empty?
          redirects << { url: current, status: res.code.to_i, location: location }
          current = URI.join(current, location).to_s
          next
        end

        return {
          ok: true, url: url, final_url: current, status: res.code.to_i,
          headers: header_map(res),
          set_cookie: res.get_fields('set-cookie') || [],
          redirects: redirects,
          body_excerpt: res.body.to_s[0, MAX_BODY]
        }
      end
      { ok: false, error: 'too_many_redirects', url: url, redirects: redirects }
    rescue StandardError => e
      { ok: false, error: "#{e.class}: #{safe_text(e.message, 160)}", url: url, redirects: redirects }
    end

    def header_map(res)
      out = {}
      res.each_header do |key, value|
        k = key.to_s.downcase
        next if k == 'set-cookie'
        out[k] = safe_text(value, 2000)
      end
      out
    end

    # ------------------------------------------------------------------- tls
    def tls_report(host, port, timeout: 8)
      info = inspect_certificate(host, port, timeout: timeout)

      protocols = if defined?(NetworkAnalyzer::DeepProbes) && NetworkAnalyzer::DeepProbes.respond_to?(:tls_enum)
                    NetworkAnalyzer::DeepProbes.tls_enum(host, port, timeout: 4)
                  else
                    { verified: false, protocols: {} }
                  end

      verify = verify_certificate(host, port, timeout: timeout)
      cert = info[:certificate] || {}
      {
        enabled: info[:ok] == true,
        version: info[:version],
        cipher: info[:cipher],
        certificate: {
          subject: cert[:subject], issuer: cert[:issuer], serial: cert[:serial],
          not_before: cert[:not_before], not_after: cert[:not_after],
          days_left: cert[:days_left], san: Array(cert[:san]).first(20)
        },
        verification: verify,
        protocols: protocols[:protocols] || {},
        protocols_verified: protocols[:verified] == true,
        error: info[:error]
      }
    rescue StandardError => e
      { enabled: false, error: "#{e.class}: #{safe_text(e.message, 160)}" }
    end

    # Sertifikayı doğrulama sonucundan bağımsız okur (VERIFY_NONE). Böylece
    # güvenilmeyen sertifikada bile konu/issuer/SAN/süre gözlenebilir; güven
    # kararı ayrı `verify_certificate` çağrısından gelir.
    def inspect_certificate(host, port, timeout: 8)
      ctx = OpenSSL::SSL::SSLContext.new
      ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
      tcp = Socket.tcp(host, port, connect_timeout: timeout)
      ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
      ssl.hostname = host if ssl.respond_to?(:hostname=)
      ssl.sync_close = true
      ssl.connect
      cert = ssl.peer_cert
      raise OpenSSL::SSL::SSLError, 'no_peer_certificate' unless cert

      san_ext = cert.extensions.find { |e| e.oid == 'subjectAltName' }
      {
        ok: true,
        version: ssl.ssl_version,
        cipher: ssl.cipher&.first,
        certificate: {
          subject: cert.subject.to_s,
          issuer: cert.issuer.to_s,
          serial: cert.serial.to_s,
          not_before: cert.not_before.utc.iso8601,
          not_after: cert.not_after.utc.iso8601,
          days_left: ((cert.not_after - Time.now) / 86_400).floor,
          san: san_ext ? san_ext.value.split(/,\s*/) : []
        }
      }
    rescue StandardError => e
      { ok: false, error: "#{e.class}: #{safe_text(e.message, 160)}" }
    ensure
      begin; ssl&.close; rescue StandardError; end
      begin; tcp&.close; rescue StandardError; end
    end

    # Sertifika zincirini gerçekten doğrular (VERIFY_PEER + sistem CA deposu).
    def verify_certificate(host, port, timeout: 8)
      ctx = OpenSSL::SSL::SSLContext.new
      ctx.verify_mode = OpenSSL::SSL::VERIFY_PEER
      ctx.cert_store = OpenSSL::X509::Store.new.tap(&:set_default_paths)
      tcp = Socket.tcp(host, port, connect_timeout: timeout)
      ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
      ssl.hostname = host if ssl.respond_to?(:hostname=)
      ssl.sync_close = true
      ssl.connect
      { verified: true, error: nil }
    rescue StandardError => e
      { verified: false, error: "#{e.class}: #{safe_text(e.message, 160)}" }
    ensure
      begin; ssl&.close; rescue StandardError; end
      begin; tcp&.close; rescue StandardError; end
    end

    # --------------------------------------------------------------- headers
    def security_headers(headers)
      present = {}
      missing = []
      SECURITY_HEADERS.each do |name, meta|
        value = headers[name].to_s
        if value.strip.empty?
          missing << { name: name, label: meta[:label], severity: meta[:severity] }
        else
          present[name] = value
        end
      end
      frame = headers['x-frame-options'].to_s
      csp = headers['content-security-policy'].to_s
      present['frame_protection'] = if !frame.empty?
                                      'x-frame-options'
                                    elsif csp.downcase.include?('frame-ancestors')
                                      'csp_frame_ancestors'
                                    end
      hsts = present['strict-transport-security'].to_s
      present['hsts_max_age'] = hsts[/max-age\s*=\s*(\d+)/i, 1]&.to_i
      present['hsts_include_subdomains'] = hsts.match?(/includeSubDomains/i)
      present['hsts_preload'] = hsts.match?(/preload/i)
      {
        present: present,
        missing: missing,
        server: headers['server'],
        powered_by: headers['x-powered-by'],
        content_type: headers['content-type'],
        location: headers['location']
      }
    end

    def parse_cookies(lines)
      Array(lines).first(30).map do |raw|
        parts = raw.to_s.split(';').map(&:strip)
        pair = parts.shift.to_s
        name = pair.split('=', 2).first.to_s
        attrs = parts.each_with_object({}) do |part, out|
          k, v = part.split('=', 2)
          out[k.to_s.downcase] = v.nil? ? true : v
        end
        {
          name: safe_text(name, 80),
          value: '[redacted]',
          secure: attrs.key?('secure'),
          httponly: attrs.key?('httponly'),
          samesite: attrs['samesite'],
          domain: attrs['domain'],
          path: attrs['path'],
          max_age: attrs['max-age']
        }
      end
    end

    def cors_posture(headers)
      origin = headers['access-control-allow-origin'].to_s
      credentials = headers['access-control-allow-credentials'].to_s.downcase == 'true'
      {
        allow_origin: origin,
        allow_credentials: credentials,
        allow_methods: headers['access-control-allow-methods'],
        allow_headers: headers['access-control-allow-headers'],
        wildcard: origin == '*',
        wildcard_with_credentials: origin == '*' && credentials
      }
    end

    # ---------------------------------------------------------- observations
    def build_observations(security, cookies, cors, methods, tls, scheme, headers)
      obs = []
      security[:missing].each do |m|
        next if m[:name] == 'permissions-policy' && !headers['feature-policy'].to_s.empty?
        obs << { id: "missing_#{m[:name].tr('-', '_')}", severity: m[:severity],
                 fact: "#{m[:label]} başlığı yok.", verified: true }
      end

      hsts = security[:present]['strict-transport-security'].to_s
      if hsts.match?(/max-age\s*=\s*0\b/i)
        obs << { id: 'hsts_disabled', severity: 'medium', fact: 'HSTS max-age=0; koruma devre dışı.', verified: true }
      end

      csp = security[:present]['content-security-policy'].to_s
      if csp.match?(/unsafe-inline/i) || csp.match?(/unsafe-eval/i)
        obs << { id: 'csp_unsafe_directives', severity: 'low',
                 fact: "CSP 'unsafe-inline' veya 'unsafe-eval' içeriyor.", verified: true }
      end

      cookies.each do |c|
        missing = []
        missing << 'Secure' unless c[:secure]
        missing << 'HttpOnly' unless c[:httponly]
        next if missing.empty?
        obs << { id: 'cookie_flags_missing', severity: 'medium',
                 fact: "#{c[:name]} çerezinde #{missing.join(' / ')} eksik.", verified: true }
      end

      if cors[:wildcard_with_credentials]
        obs << { id: 'cors_wildcard_with_credentials', severity: 'high',
                 fact: 'Access-Control-Allow-Origin=* ve Allow-Credentials=true birlikte.', verified: true }
      elsif cors[:wildcard]
        obs << { id: 'cors_wildcard', severity: 'low',
                 fact: 'Access-Control-Allow-Origin=*; kimlik bilgisi paylaşımı bağlama göre risklidir.', verified: true }
      end

      if methods[:verified] == true
        if methods.dig(:evidence, :trace_status).to_i.between?(200, 299)
          obs << { id: 'http_trace_enabled', severity: 'low', fact: 'TRACE metodu 2xx yanıt veriyor.', verified: true }
        end
        allow = Array(methods[:methods]).map(&:upcase)
        risky = allow & %w[PUT DELETE PATCH CONNECT]
        unless risky.empty?
          obs << { id: 'http_risky_methods', severity: 'medium',
                   fact: "OPTIONS Allow: #{risky.join(', ')} bildirildi (yazma denenmedi).", verified: true }
        end
      end

      if scheme != 'https'
        obs << { id: 'no_https', severity: 'high', fact: 'Son URL HTTPS değil; trafik şifresiz.', verified: true }
      end

      tls = tls.is_a?(Hash) ? tls : {}
      if scheme == 'https' && tls[:enabled] != true
        obs << { id: 'tls_handshake_failed', severity: 'high', fact: 'TLS el sıkışması kurulamadı.', verified: true }
      end
      verification = tls[:verification] || {}
      if tls[:enabled] && verification[:verified] == false
        obs << { id: 'tls_certificate_untrusted', severity: 'high',
                 fact: "Sertifika doğrulanamadı: #{verification[:error]}", verified: true }
      end
      %w[TLSv1.0 TLSv1.1].each do |legacy|
        next unless tls.dig(:protocols, legacy.to_sym, :supported) || tls.dig(:protocols, legacy, :supported)
        obs << { id: "legacy_#{legacy.tr('.', '_').downcase}", severity: legacy == 'TLSv1.0' ? 'high' : 'medium',
                 fact: "#{legacy} destekleniyor (eski protokol).", verified: true }
      end
      days = tls.dig(:certificate, :days_left)
      if days && days.to_f < 30
        obs << { id: 'certificate_expiring', severity: days.to_f.negative? ? 'high' : 'medium',
                 fact: "Sertifika #{days} gün içinde bitiyor/bitmiş.", verified: true }
      end

      if security[:server] || security[:powered_by]
        obs << { id: 'technology_disclosure', severity: 'info',
                 fact: "Teknoloji başlıkları: #{[security[:server], security[:powered_by]].compact.join(' / ')}",
                 verified: true }
      end
      obs
    end

    def score_of(observations)
      score = 100
      Array(observations).each do |o|
        score -= { 'high' => 18, 'medium' => 10, 'low' => 5, 'info' => 0 }[o[:severity].to_s].to_i
      end
      [[score, 0].max, 100].min
    end

    def grade_of(score)
      case score.to_i
      when 90..100 then 'A'
      when 80..89 then 'B'
      when 70..79 then 'C'
      when 60..69 then 'D'
      when 50..59 then 'E'
      else 'F'
      end
    end

    def error(reason)
      { status: 'error', simulated: false, reason: reason.to_s,
        note: 'Gerçek HTTP/TLS yanıtı alınamadı; gözlem üretilmedi.' }
    end

    def sanitize(value)
      case value
      when Hash
        value.each_with_object({}) do |(k, v), out|
          out[k] = sanitize(v)
        end
      when Array
        value.first(200).map { |v| sanitize(v) }
      when String
        safe_text(value, 2000)
      else
        value
      end
    end

    def safe_text(value, max = 300)
      raw = value.to_s
      text = raw.encoding == Encoding::UTF_8 ? raw : raw.dup.force_encoding(Encoding::UTF_8)
      text = text.scrub('?') unless text.valid_encoding?
      text.gsub(/[\x00-\x08\x0B\x0C\x0E-\x1F]/, '?')[0, max].to_s
    rescue StandardError
      value.to_s[0, max].to_s
    end
  end
end
