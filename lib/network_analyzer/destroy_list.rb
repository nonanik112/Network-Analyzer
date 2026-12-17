# lib/network_analyzer/destroy_list.rb
#
# DestroyList / PhishDestroy Threat Intelligence API istemcisi (Ruby uyarlaması).
# Resmi doküman: https://api.destroy.tools/ (anahtar gerektirmez, /v1 öneki).
#
# Güvenlik ilkeleri:
# - Yalnızca yapılandırılmış sabit taban adrese istek atar; kullanıcı girdisi
#   hedef URL olarak kullanılmaz (SSRF yok). Taban adres HTTPS olmalıdır;
#   HTTP yalnızca loopback test sunucuları için kabul edilir.
# - Yanıtlar güvenilmeyen veri olarak işaretlenir (`untrusted: true`), derinlik
#   ve uzunluk sınırlarıyla temizlenir. Domain/URL'ler otomatik ziyaret edilmez.
# - HTTP durumu kontrol edilir; 429/503/410/404/400 ve ağ hataları "temiz"
#   hüküm sayılmaz. Hata yanıtlarında `threat:false` gibi bir hüküm üretilmez.
# - Listede olmamak güvenli garanti değildir; `safe_guarantee:false` eklenir.
# - Onay kapısı (consent + authorized) dashboard rotalarında uygulanır; bu
#   sınıf yalnızca istemcidir ve ağ dışına çağrılmadan önce kapı geçilmelidir.

require 'net/http'
require 'uri'
require 'json'
require 'openssl'
require 'time'

module NetworkAnalyzer
  class DestroyList
    DEFAULT_BASE_URL = 'https://api.destroy.tools'
    SOURCE = 'destroylist'
    API_DOCS = 'https://api.destroy.tools/'
    LISTS = %w[primary community primary_active community_active primary_content community_content].freeze
    FEED_FORMATS = %w[txt json csv hosts adblock rpz dnsmasq unbound stix].freeze
    MAX_BULK = 500
    MAX_SEARCH_LIMIT = 200
    MAX_INPUT_LENGTH = 2048
    MAX_DEFAULT_BYTES = 1_000_000
    DISCLAIMER = 'Listede olmaması güvenli garanti değildir. API yanıtları güvenilmeyen veridir; ' \
                 'içerik çalıştırılmaz, domain/URL otomatik ziyaret edilmez ve hata durumu temiz hüküm sayılmaz.'

    class ResponseTooLarge < StandardError; end

    attr_reader :base_url

    def initialize(base_url: ENV['NETANALYZER_DESTROYLIST_URL'] || DEFAULT_BASE_URL,
                   open_timeout: 5, read_timeout: 12, write_timeout: 8)
      @base_url = normalize_base_url(base_url)
      raise ArgumentError, 'invalid_destroy_list_base_url' unless @base_url
      @open_timeout = open_timeout.to_f
      @read_timeout = read_timeout.to_f
      @write_timeout = write_timeout.to_f
    end

    # ── Genel / meta uçları ────────────────────────────────────────────
    def health
      get_json('/v1/health', status_on_503: 'unavailable', reason_on_503: 'service_unavailable')
    end

    def stats
      get_json('/v1/stats')
    end

    def feeds
      get_json('/v1/feeds')
    end

    # ── Domain kontrolü ───────────────────────────────────────────────
    def check(domain, format: nil)
      value = validate_input(domain)
      return error('invalid_domain', 'Domain veya HTTP(S) URL gerekir') unless value
      fmt = format.to_s.strip.downcase
      if !fmt.empty? && fmt != 'brief'
        return error('invalid_format', 'check için format yalnızca brief veya boş olabilir')
      end
      query = { 'domain' => value }
      query['format'] = 'brief' unless fmt.empty?
      if fmt == 'brief'
        raw = request_raw(:get, '/v1/check', query: query, max_bytes: 16_384)
        return raw unless ok_raw?(raw)
        text = raw[:body].to_s.strip
        verdict = text.split(/\s+/).first.to_s
        return wrap({
          'brief' => truncate(text, 500),
          'brief_verdict' => verdict,
          'threat' => verdict == 'phishing',
          'input' => value,
          'format' => 'brief'
        }, status: 'completed', endpoint: '/v1/check?format=brief')
      end
      result = nil
      with_parse(:get, '/v1/check', query: query) do |payload, meta|
        result = wrap(merge_input(payload, value), status: 'completed', endpoint: '/v1/check', http_status: meta[:http_status])
      end
      result || @last_error
    end

    def check_bulk(domains)
      return error('invalid_domains', 'domains dizisi gerekir') unless domains.is_a?(Array)
      cleaned = []
      domains.first(MAX_BULK + 1).each do |d|
        s = d.to_s.strip
        next if s.empty?
        return error('invalid_domain', 'Domain/URL çok uzun veya kontrol karakteri içeriyor') if s.length > MAX_INPUT_LENGTH || s.match?(/[\x00-\x1f\x7f]/)
        cleaned << s
      end
      return error('empty_domains', 'En az bir domain gerekir') if cleaned.empty?
      return error('too_many_domains', "En fazla #{MAX_BULK} domain gönderilebilir") if cleaned.length > MAX_BULK
      result = nil
      with_parse(:post, '/v1/check/bulk', body: { 'domains' => cleaned }) do |payload, meta|
        result = wrap(payload, status: 'completed', endpoint: '/v1/check/bulk', http_status: meta[:http_status],
                               extra: { 'input_count' => cleaned.length })
      end
      result || @last_error
    end

    def search(query, limit: 50)
      q = validate_text(query, min: 3, max: 200)
      return error('invalid_query', 'Arama metni en az 3, en fazla 200 karakter olmalıdır') unless q
      lim = clamp_int(limit, default: 50, min: 1, max: MAX_SEARCH_LIMIT)
      return error('invalid_limit', "limit 1-#{MAX_SEARCH_LIMIT} arasında olmalıdır") unless lim
      result = nil
      with_parse(:get, '/v1/search', query: { 'q' => q, 'limit' => lim }) do |payload, meta|
        result = wrap(payload, status: 'completed', endpoint: '/v1/search', http_status: meta[:http_status],
                               extra: { 'query' => q, 'limit' => lim })
      end
      result || @last_error
    end

    # ── Zeka (intelligence) uçları ────────────────────────────────────
    def investigate(domain)
      value = validate_input(domain)
      return error('invalid_domain', 'Domain veya HTTP(S) URL gerekir') unless value
      result = nil
      with_parse(:get, '/v1/investigate', query: { 'domain' => value }) do |payload, meta|
        result = wrap(merge_input(payload, value), status: 'completed', endpoint: '/v1/investigate', http_status: meta[:http_status])
      end
      result || @last_error
    end

    def intel(domain)
      value = validate_input(domain)
      return error('invalid_domain', 'Domain veya HTTP(S) URL gerekir') unless value
      result = nil
      with_parse(:get, '/v1/intel', query: { 'domain' => value }, not_found_status: 'not_found') do |payload, meta|
        result = wrap(merge_input(payload, value), status: 'completed', endpoint: '/v1/intel', http_status: meta[:http_status])
      end
      result || @last_error
    end

    def intel_search(query, limit: 5)
      q = validate_text(query, min: 3, max: 200)
      return error('invalid_query', 'Arama metni en az 3 karakter olmalıdır') unless q
      lim = clamp_int(limit, default: 5, min: 1, max: 10)
      return error('invalid_limit', 'limit 1-10 arasında olmalıdır') unless lim
      result = nil
      with_parse(:get, '/v1/intel/search', query: { 'q' => q, 'limit' => lim }) do |payload, meta|
        result = wrap(payload, status: 'completed', endpoint: '/v1/intel/search', http_status: meta[:http_status],
                               extra: { 'query' => q, 'limit' => lim })
      end
      result || @last_error
    end

    def similar(domain, limit: 50)
      value = validate_input(domain)
      return error('invalid_domain', 'Domain veya HTTP(S) URL gerekir') unless value
      lim = clamp_int(limit, default: 50, min: 1, max: 200)
      return error('invalid_limit', 'limit 1-200 arasında olmalıdır') unless lim
      result = nil
      with_parse(:get, '/v1/similar', query: { 'domain' => value, 'limit' => lim }) do |payload, meta|
        result = wrap(merge_input(payload, value), status: 'completed', endpoint: '/v1/similar', http_status: meta[:http_status])
      end
      result || @last_error
    end

    def campaign(brand: nil, kit: nil, limit: 50, offset: 0)
      b = brand.to_s.strip
      k = kit.to_s.strip
      return error('invalid_campaign', 'brand veya kit en fazla 120 karakter olmalıdır') if b.length > 120 || k.length > 120
      return error('invalid_campaign', 'brand/kit kontrol karakteri içeremez') if (b + k).match?(/[\x00-\x1f\x7f]/)
      lim = clamp_int(limit, default: 50, min: 1, max: 500)
      return error('invalid_limit', 'limit 1-500 arasında olmalıdır') unless lim
      off = clamp_int(offset, default: 0, min: 0, max: 100_000)
      return error('invalid_offset') unless off
      query = { 'limit' => lim, 'offset' => off }
      query['brand'] = b unless b.empty?
      query['kit'] = k unless k.empty?
      result = nil
      with_parse(:get, '/v1/campaign', query: query) do |payload, meta|
        result = wrap(payload, status: 'completed', endpoint: '/v1/campaign', http_status: meta[:http_status])
      end
      result || @last_error
    end

    # ── Feed / delta ──────────────────────────────────────────────────
    def feed(list, format: 'json', max_bytes: 262_144)
      lst = list.to_s.strip.downcase
      fmt = format.to_s.strip.downcase
      fmt = 'json' if fmt.empty?
      return error('invalid_list', "Geçerli listeler: #{LISTS.join(', ')}") unless LISTS.include?(lst)
      return error('invalid_format', "Geçerli formatlar: #{FEED_FORMATS.join(', ')}") unless FEED_FORMATS.include?(fmt)
      path = fmt == 'json' ? "/v1/feed/#{lst}.json" : "/v1/feed/#{lst}.#{fmt}"
      raw = request_raw(:get, path, max_bytes: [max_bytes.to_i, 64_000].max.clamp(64_000, 1_048_576))
      return raw unless ok_raw?(raw)
      truncated = raw[:truncated] ? true : false
      status = truncated ? 'partial' : 'completed'
      extra = { 'list' => lst, 'format' => fmt, 'truncated' => truncated, 'max_bytes' => raw[:max_bytes] }
      if fmt == 'json' && !truncated
        payload = begin
          JSON.parse(raw[:body])
        rescue JSON::ParserError
          return error('invalid_response', 'Feed JSON yanıtı ayrıştırılamadı', http_status: raw[:http_status])
        end
        return wrap(payload, status: status, endpoint: path, http_status: raw[:http_status], extra: extra)
      elsif fmt == 'json'
        return wrap({ 'raw_partial' => truncate(raw[:body].to_s, 2000) }, status: 'partial', endpoint: path,
                      http_status: raw[:http_status], extra: extra)
      end
      wrap({ 'content' => raw[:body].to_s, 'format' => fmt }, status: status, endpoint: path,
            http_status: raw[:http_status], extra: extra, max_string: [raw[:max_bytes].to_i, 64_000].max)
    end

    def delta(list, since:, limit: 50_000, max_bytes: 524_288)
      lst = list.to_s.strip.downcase
      return error('invalid_list', "Geçerli listeler: #{LISTS.join(', ')}") unless LISTS.include?(lst)
      cursor = since.to_s.strip
      return error('invalid_since', 'since ISO-8601 tarih veya next_since imleci gerekir') if cursor.empty? || cursor.length > 200 || cursor.match?(/[\x00-\x1f\x7f]/)
      lim = clamp_int(limit, default: 50_000, min: 1, max: 100_000)
      return error('invalid_limit', 'limit 1-100000 arasında olmalıdır') unless lim
      raw = request_raw(:get, "/v1/feed/#{lst}/delta", query: { 'since' => cursor, 'limit' => lim }, max_bytes: max_bytes)
      return raw unless ok_raw?(raw)
      payload = begin
        JSON.parse(raw[:body])
      rescue JSON::ParserError
        return error('invalid_response', 'Delta yanıtı ayrıştırılamadı', http_status: raw[:http_status])
      end
      wrap(payload, status: 'completed', endpoint: "/v1/feed/#{lst}/delta", http_status: raw[:http_status],
                     extra: { 'list' => lst, 'truncated_response' => raw[:truncated] ? true : false })
    end

    # Yapılandırma özeti (bilgi amaçlı; dış istek yapmaz).
    def config
      {
        status: 'ok',
        source: SOURCE,
        base_url: @base_url,
        docs: API_DOCS,
        no_api_key_required: true,
        endpoints: %w[/v1/check /v1/check/bulk /v1/search /v1/feeds /v1/feed/{list} /v1/feed/{list}/delta
                      /v1/stats /v1/health /v1/investigate /v1/intel /v1/intel/search /v1/similar /v1/campaign],
        lists: LISTS,
        feed_formats: FEED_FORMATS,
        max_bulk: MAX_BULK,
        untrusted_responses: true,
        simulated: false,
        disclaimer: DISCLAIMER
      }
    end

    # Güvenilmeyen API yanıtlarını derinlik/uzunluk sınırlarıyla kopyalar.
    def self.sanitize_untrusted(value, depth = 0, max_array = 500, max_string = 4000)
      return '[truncated]' if depth > 8
      case value
      when Hash
        value.each_with_object({}) do |(k, v), out|
          next if out.size >= 300
          out[k.to_s[0, 120]] = sanitize_untrusted(v, depth + 1, max_array, max_string)
        end
      when Array
        value.first(max_array).map { |v| sanitize_untrusted(v, depth + 1, max_array, max_string) }
      when String
        value.gsub(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/, '').gsub(/[ \t]+/, ' ')[0, max_string].to_s
      when Integer, Float, TrueClass, FalseClass, NilClass
        value
      else
        value.to_s[0, max_string]
      end
    end

    def self.truthy(value)
      v = value.is_a?(String) ? value.strip.downcase : value
      [true, 1, '1', 'true', 'yes', 'on', 'evet'].include?(v)
    end

    private

    def normalize_base_url(url)
      parsed = URI.parse(url.to_s.strip)
      return nil if parsed.userinfo || parsed.query || parsed.fragment
      return nil unless parsed.path.nil? || parsed.path.empty? || parsed.path == '/'
      host = parsed.host.to_s.downcase
      return nil if host.empty?
      if parsed.scheme == 'https'
        # HTTPS herkese açık sabit API tabanı için geçerli.
      elsif parsed.scheme == 'http' && %w[127.0.0.1 localhost ::1].include?(host)
        # HTTP yalnızca yerel test stub'ları için.
      else
        return nil
      end
      port = parsed.port
      base = "#{parsed.scheme}://#{host}"
      base += ":#{port}" if port && port != (parsed.scheme == 'https' ? 443 : 80)
      base
    rescue URI::InvalidURIError
      nil
    end

    def validate_input(value)
      s = value.to_s.strip
      return nil if s.empty? || s.length > MAX_INPUT_LENGTH || s.match?(/[\x00-\x1f\x7f]/)
      s
    end

    def validate_text(value, min:, max:)
      s = value.to_s.strip
      return nil if s.length < min || s.length > max || s.match?(/[\x00-\x1f\x7f]/)
      s
    end

    def clamp_int(value, default:, min:, max:)
      return default if value.nil? || value.to_s.strip.empty?
      text = value.to_s.strip
      return nil unless text.match?(/\A-?\d+\z/)
      n = text.to_i
      return nil unless n.between?(min, max)
      n
    end

    def merge_input(payload, value)
      return payload unless payload.is_a?(Hash)
      payload.each_with_object({}) { |(k, v), out| out[k] = v }.merge('input' => value)
    end

    def get_json(path, query: nil, not_found_status: nil, status_on_503: nil, reason_on_503: nil)
      result = nil
      with_parse(:get, path, query: query, not_found_status: not_found_status,
                                  status_on_503: status_on_503, reason_on_503: reason_on_503) do |payload, meta|
        result = wrap(payload, status: 'completed', endpoint: path, http_status: meta[:http_status])
      end
      result || @last_error
    end

    # with_parse: istek atar; başarılı 2xx JSON yanıtında blok çağırır.
    # Hata durumunda @last_error atanır ve nil döner.
    def with_parse(method, path, query: nil, body: nil, not_found_status: nil,
                   status_on_503: nil, reason_on_503: nil)
      @last_error = nil
      raw = request_raw(method, path, query: query, body: body, max_bytes: MAX_DEFAULT_BYTES,
                                      not_found_status: not_found_status, status_on_503: status_on_503,
                                      reason_on_503: reason_on_503, expect_json: true)
      unless ok_raw?(raw)
        @last_error = raw
        return nil
      end
      payload = begin
        JSON.parse(raw[:body])
      rescue JSON::ParserError
        @last_error = error('invalid_response', 'API yanıtı geçerli JSON değil', http_status: raw[:http_status])
        return nil
      end
      yield(payload, raw)
      true
    end

    # Düşük seviyeli HTTP isteği. Hata durumunda {error:true, ...} döner.
    def request_raw(method, path, query: nil, body: nil, max_bytes: MAX_DEFAULT_BYTES,
                    not_found_status: nil, status_on_503: nil, reason_on_503: nil, expect_json: false)
      uri = URI.parse("#{@base_url}#{path}")
      uri.query = URI.encode_www_form(query) if query && !query.empty?
      req = case method
            when :get then Net::HTTP::Get.new(uri)
            when :post then Net::HTTP::Post.new(uri)
            else raise ArgumentError, 'unsupported_method'
            end
      req['Accept'] = expect_json ? 'application/json' : 'application/json, text/plain;q=0.8'
      req['User-Agent'] = 'NetAnalyzerPRO/4.0 (DestroyList Ruby client)'
      if body
        req['Content-Type'] = 'application/json'
        req.body = JSON.generate(body)
      end

      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = uri.scheme == 'https'
      http.verify_mode = OpenSSL::SSL::VERIFY_PEER if http.use_ssl?
      http.open_timeout = @open_timeout
      http.read_timeout = @read_timeout
      begin
        http.write_timeout = @write_timeout
      rescue NoMethodError
        nil
      end

      status = nil
      headers = {}
      response_body = +''
      truncated = false
      begin
        http.start do |conn|
          conn.request(req) do |res|
            status = res.code.to_i
            headers = res.to_hash
            res.read_body do |chunk|
              response_body << chunk
              if response_body.bytesize > max_bytes
                truncated = true
                raise ResponseTooLarge
              end
            end
          end
        end
      rescue ResponseTooLarge
        # Taban akış kesildi; kısmi gövde üst katmanda değerlendirilir.
        truncated = true
      rescue Net::OpenTimeout, Net::ReadTimeout, Timeout::Error
        return error('timeout', 'DestroyList API zaman aşımına uğradı', reason: 'timeout')
      rescue OpenSSL::SSL::SSLError => e
        return error('tls_error', "TLS hatası: #{safe_text(e.message)}", reason: 'tls_error')
      rescue SocketError, SystemCallError, IOError, EOFError => e
        return error('network_error', "Ağ hatası: #{safe_text(e.message)}", reason: 'network_error')
      rescue => e
        return error('request_failed', "İstek hatası: #{safe_text(e.message)}", reason: 'request_failed')
      end

      return error('no_response', 'API yanıt vermedi', reason: 'no_response') unless status
      parsed_error = parse_error_payload(response_body)
      retry_after = parse_retry_after(headers, parsed_error)

      if status == 429
        body_retry = parse_json_hash(response_body)['retry_after']
        retry_after ||= body_retry if body_retry.is_a?(Numeric)
        return error('rate_limited', parsed_error || 'API hız sınırı (429)', http_status: 429,
                     reason: 'rate_limited', extra: { 'retry_after' => retry_after,
                     'retry_after_present' => !retry_after.nil? })
      end
      if status == 503
        return error('service_unavailable', parsed_error || 'DestroyList servisi geçici olarak kullanılamıyor',
                     http_status: 503, status: status_on_503 || 'unavailable',
                     reason: reason_on_503 || 'service_unavailable')
      end
      if status == 410
        full_feed = parse_json_hash(response_body)['full_feed']
        return error('delta_expired', parsed_error || 'Delta imleci 30 günden eski; tam feed indirilmeli',
                     http_status: 410, reason: 'delta_expired',
                     extra: { 'full_feed' => full_feed.to_s[0, 500] })
      end
      if status == 404
        if not_found_status == 'not_found'
          payload = parse_json_hash(response_body)
          payload['found'] = false unless payload.key?('found')
          return wrap(payload, status: 'not_found', endpoint: path, http_status: 404,
                                 error: parsed_error || 'not_found', extra: { 'reason' => 'not_found' })
        end
        return error('not_found', parsed_error || 'Kayıt bulunamadı', http_status: 404, reason: 'not_found')
      end
      if status == 400
        return error('invalid_request', parsed_error || 'API girdiyi reddetti', http_status: 400, reason: 'invalid_request')
      end
      if status == 405
        return error('method_not_allowed', parsed_error || 'Metot desteklenmiyor', http_status: 405, reason: 'method_not_allowed')
      end
      if status == 413
        return error('payload_too_large', parsed_error || 'Gövde çok büyük', http_status: 413, reason: 'payload_too_large')
      end
      unless (200..299).cover?(status)
        return error('http_error', parsed_error || "API HTTP #{status} döndürdü", http_status: status,
                     reason: 'http_error', extra: { 'api_error' => parsed_error })
      end

      if truncated && expect_json
        return error('response_too_large', 'API yanıtı izin verilen boyutu aştı', http_status: status,
                     reason: 'response_too_large')
      end

      { error: false, http_status: status, body: response_body, truncated: truncated, max_bytes: max_bytes, headers: headers }
    rescue URI::InvalidURIError
      error('invalid_url', 'Geçersiz API adresi')
    end

    def parse_json_hash(text)
      parsed = JSON.parse(text.to_s)
      parsed.is_a?(Hash) ? parsed : {}
    rescue JSON::ParserError
      {}
    end

    def parse_error_payload(text)
      data = parse_json_hash(text)
      return nil if data.empty?
      err = data['error'] || data['message']
      case err
      when Hash then (err['message'] || err['error'] || err['type']).to_s[0, 300]
      when String then err[0, 300]
      else nil
      end
    end

    def parse_retry_after(headers, _parsed_error)
      raw = Array(headers['retry-after']).first
      value = raw.to_s.strip
      return value.to_i if value.match?(/\A\d+\z/)
      return value[0, 80] unless value.empty?
      nil
    end

    def ok_raw?(raw)
      raw.is_a?(Hash) && raw[:error] == false
    end

    def wrap(payload, status:, endpoint:, http_status: nil, extra: {}, error: nil, max_string: 4000)
      data = payload.is_a?(Hash) ? payload : { 'data' => payload }
      cleaned = self.class.sanitize_untrusted(data, 0, 500, max_string)
      result = cleaned.is_a?(Hash) ? cleaned : { 'data' => cleaned }
      if status == 'completed'
        result['safe_guarantee'] = false
        result['listed'] = result['threat'] if result.key?('threat') && !result.key?('listed') &&
                                                [true, false].include?(result['threat'])
      end
      result.merge(
        'status' => status,
        'source' => SOURCE,
        'source_docs' => API_DOCS,
        'endpoint' => endpoint,
        'http_status' => http_status,
        'untrusted' => true,
        'simulated' => false,
        'auto_visit' => false,
        'disclaimer' => DISCLAIMER,
        'queried_at' => Time.now.utc.iso8601
      ).merge(extra || {})
    end

    def error(reason_or_message, detail = nil, http_status: nil, status: 'error', reason: nil, extra: {})
      reason_value = reason || reason_or_message
      message = detail || reason_or_message
      out = {
        'status' => status,
        'reason' => reason_value.to_s,
        'error' => safe_text(message),
        'source' => SOURCE,
        'untrusted' => true,
        'simulated' => false,
        'safe_guarantee' => false,
        'http_status' => http_status,
        'disclaimer' => DISCLAIMER,
        'queried_at' => Time.now.utc.iso8601
      }
      out.merge!(extra || {})
      out
    end

    def safe_text(value)
      value.to_s.encode('UTF-8', invalid: :replace, undef: :replace, replace: '?')[0, 300].to_s
    rescue StandardError
      value.to_s.b[0, 300].to_s
    end

    def truncate(text, max)
      text.to_s.gsub(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/, '')[0, max].to_s
    end
  end
end
