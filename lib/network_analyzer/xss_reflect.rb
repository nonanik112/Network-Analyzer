# lib/network_analyzer/xss_reflect.rb
#
# XSS Attack — yalnizca YANSIMA (reflection) testi.
#
# Gercek zararli payload, olay tetikleyici (onerror/onload), `<script>` veya
# tarayici calistirmasi YOKTUR. Her parametre icin zararsiz ve essiz bir
# isaretleyici gonderilir:
#   <nxNNNN>   -> HTML baglaminda kodlanmadan donuyorsa potansiyel XSS
#
# Sonuc:
#   reflected_raw      : isaretleyici yanitta ham `<...>` olarak gorunuyor
#   reflected_encoded  : yalnizca `&lt;...&gt;` olarak gorunuyor (guvenli cikti)
#   not_reflected      : parametre yanitta gorunmedi
#   error              : istek basarisiz (fail-closed; "temiz" denmez)

require 'net/http'
require 'uri'
require 'securerandom'
require 'time'

module NetworkAnalyzer
  module XssReflect
    module_function

    DEFAULT_PARAMS = %w[q s search query name id lang redirect url].freeze
    MAX_PARAMS = 12
    MAX_BODY = 400_000

    def test(url, params: nil, timeout: 8)
      raw_url = url.to_s.strip
      return { status: 'error', error: 'url_required', simulated: false } if raw_url.empty?
      raw_url = "http://#{raw_url}" unless raw_url.match?(%r{\Ahttps?://}i)

      uri = URI(raw_url)
      return { status: 'error', error: 'unsupported_scheme', simulated: false } unless %w[http https].include?(uri.scheme)
      return { status: 'error', error: 'invalid_host', simulated: false } if uri.host.to_s.empty?

      list = Array(params).map(&:to_s).map(&:strip).reject(&:empty?)
      list = DEFAULT_PARAMS if list.empty?
      list = list.first(MAX_PARAMS)

      findings = list.map { |param| probe_param(uri, param, timeout) }

      raw_hits = findings.select { |f| f[:state] == 'reflected_raw' }
      encoded_hits = findings.select { |f| f[:state] == 'reflected_encoded' }
      errors = findings.select { |f| f[:state] == 'error' }

      {
        status: 'ok',
        engine: 'xss_reflect_ruby',
        simulated: false,
        safe_mode: true,
        payload_executed: false,
        target: uri.to_s,
        generated_at: Time.now.utc.iso8601,
        checked_params: list,
        findings: findings,
        summary: {
          tested: findings.length,
          reflected_raw: raw_hits.length,
          reflected_encoded: encoded_hits.length,
          not_reflected: findings.count { |f| f[:state] == 'not_reflected' },
          errors: errors.length
        },
        verdict: if raw_hits.any?
                   'potansiyel_xss_yansimasi'
                 elsif encoded_hits.any?
                   'yansima_var_ama_kodlanmis'
                 elsif errors.length == findings.length
                   'dogrulanamadi'
                 else
                   'yansima_bulunmadi'
                 end,
        note: 'Yalnizca zararsiz isaretleyici yansimasi test edilir; script calistirilmaz, ' \
              'form gonderilmez, oturum acilmaz. "Yansima bulunmadi" tek basina guvenli hukmu degildir.'
      }
    rescue => e
      { status: 'error', engine: 'xss_reflect_ruby', simulated: false,
        error: e.class.to_s, message: e.message.to_s[0, 240] }
    end

    def probe_param(uri, param, timeout)
      marker = "nx#{SecureRandom.hex(3)}"
      payload = "<#{marker}>"
      target = with_param(uri, param, payload)

      resp = http_get(target, timeout)
      return { param: param, state: 'error', error: resp[:error] } unless resp[:ok]

      body = resp[:body].to_s[0, MAX_BODY]
      encoded_variants = [
        "&lt;#{marker}&gt;",
        "&#60;#{marker}&#62;",
        "&#x3C;#{marker}&#x3E;",
        "&lt;#{marker}&#62;"
      ]

      state = if body.include?(payload)
                'reflected_raw'
              elsif encoded_variants.any? { |v| body.include?(v) }
                'reflected_encoded'
              elsif body.include?(marker)
                'reflected_text'
              else
                'not_reflected'
              end

      {
        param: param,
        state: state,
        http_status: resp[:status],
        content_type: resp[:content_type],
        final_url: resp[:url],
        marker: marker,
        evidence: state == 'reflected_raw' ? "Ham <#{marker}> yanitta bulundu" : nil
      }.compact
    rescue => e
      { param: param, state: 'error', error: e.class.to_s }
    end

    def with_param(uri, param, value)
      pairs = URI.decode_www_form(uri.query.to_s)
      pairs.reject! { |(k, _v)| k == param }
      pairs << [param, value]
      copy = uri.dup
      copy.query = URI.encode_www_form(pairs)
      copy
    end

    def http_get(uri, timeout)
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = uri.scheme == 'https'
      http.verify_mode = OpenSSL::SSL::VERIFY_NONE if http.use_ssl?
      http.open_timeout = [timeout, 5].min
      http.read_timeout = timeout
      req = Net::HTTP::Get.new(uri.request_uri)
      req['User-Agent'] = 'NetAnalyzer-XssReflect/1.0 (safe reflection check)'
      req['Accept'] = 'text/html,application/xhtml+xml'
      res = http.request(req)
      { ok: true, status: res.code.to_i, body: res.body.to_s,
        content_type: res['content-type'].to_s, url: uri.to_s }
    rescue => e
      { ok: false, error: "#{e.class}: #{e.message}"[0, 160] }
    end
  end
end
