# lib/network_analyzer/osint_hunter.rb
#
# OsintHunter (MIT) işlevlerinin Ruby uyarlaması — görünüm/UI yoktur.
# Yalnızca genel kaynaklara HTTP/DNS sorgusu yapar; hiçbir sonucu uydurmaz.
#
# Etik/kapsam:
#   - Üçüncü taraf OSINT yalnızca açık onay ile çalışır:
#       payload["consent"] == true ve payload["authorized"] == true
#   - Her çalıştırma AuthzScope denetim kaydına yazılır.
#   - Kaynak erişilemezse status:"unavailable" / "error" döner; sahte veri yok.
#
# Orijinal proje: https://github.com/letox4/OsintHunter (MIT)

require 'json'
require 'net/http'
require 'uri'
require 'resolv'
require 'ipaddr'
require 'timeout'
require 'time'
require 'digest'
require 'securerandom'

module NetworkAnalyzer
  module OsintHunter
    ROOT       = File.expand_path('../..', __dir__)
    SITES_FILE = ENV['NETANALYZER_OSINT_SITES'] || File.join(ROOT, 'config', 'osint_sites.json')
    RESULTS    = {}
    RESULTS_MUTEX = Mutex.new

    MODULES = %w[username social domain ip email websearch person].freeze
    DEFAULT_UA = 'Mozilla/5.0 (compatible; NetAnalyzer-OsintHunter/1.0; +local)'.freeze
    MAX_BODY   = 300_000

    class << self
      # ---------------------------------------------------------------- status
      def status
        loaded_sites = sites
        {
          status: 'available',
          simulated: false,
          engine: 'osint_hunter_ruby',
          upstream: 'letox4/OsintHunter (MIT)',
          consent_required: true,
          modes: MODULES,
          keyless_core: true,
          optional_keys: {
            hibp: !api_key('HIBP_API_KEY', 'NETANALYZER_HIBP_API_KEY').nil?,
            abuseipdb: !api_key('ABUSEIPDB_API_KEY').nil?,
            shodan: !api_key('SHODAN_API_KEY').nil?,
            virustotal: !api_key('VIRUSTOTAL_API_KEY').nil?,
            github: !api_key('GITHUB_TOKEN').nil?,
            serper: !api_key('SERPER_API_KEY').nil?,
            brave: !api_key('BRAVE_API_KEY').nil?,
            emailrep: !api_key('EMAILREP_API_KEY').nil?
          },
          sites_file: SITES_FILE,
          sites_loaded: loaded_sites.length,
          note: 'Yalnızca genel kaynaklar sorgulanır. Onay olmadan çalışmaz. Sonuçlar gerçek yanıtlardır; erişilemeyen kaynak "unavailable" döner.'
        }
      end

      # ---------------------------------------------------------------- run
      def run(payload)
        payload = payload.is_a?(Hash) ? payload : {}
        type  = payload['type'].to_s.strip.downcase
        value = payload['value'].to_s.strip
        opts  = payload['options'].is_a?(Hash) ? payload['options'] : {}

        return envelope(type, value, 'error', error: 'unknown_type', allowed: MODULES) unless MODULES.include?(type)
        return envelope(type, value, 'error', error: 'value_required') if value.empty?
        unless consent?(payload)
          return envelope(type, value, 'error', error: 'consent_required',
                          detail: 'consent=true ve authorized=true zorunludur')
        end

        started = Time.now
        id = SecureRandom.hex(8)
        result = begin
          case type
          when 'username'  then Username.run(value, opts)
          when 'social'    then Social.run(value, opts)
          when 'domain'    then Domain.run(value, opts)
          when 'ip'        then IP.run(value, opts)
          when 'email'     then Email.run(value, opts)
          when 'websearch' then Websearch.run(value, opts)
          when 'person'    then Websearch.person(value, opts)
          end
        rescue => e
          { status: 'error', error: e.class.to_s, message: safe_text(e.message, 240), simulated: false }
        end

        result = result.merge(
          id: id, module: type, input: value, simulated: false,
          consent: true, started_at: started.utc.iso8601,
          elapsed_ms: ((Time.now - started) * 1000).round(1)
        )
        store(id, result)
        audit(type, value, result)
        result
      end

      def fetch(id)
        RESULTS_MUTEX.synchronize { RESULTS[id.to_s] }
      end

      def recent(limit = 20)
        RESULTS_MUTEX.synchronize { RESULTS.values.last(limit) }
      end

      # Rapor için yalnızca gerçek sonuçları döndürür; engellenen/başarısız
      # çalıştırmalar denetim günlüğünde kalır, rapora kanıt olarak girmez.
      REPORT_SKIP_STATUSES = %w[error unavailable denied refused skipped empty not_found timeout].freeze

      def reportable(limit = 50)
        recent(200).reject do |r|
          r.is_a?(Hash) && REPORT_SKIP_STATUSES.include?(r[:status].to_s)
        end.last(limit)
      end

      # ------------------------------------------------------------- consent
      def consent?(payload)
        truthy?(payload['consent']) && truthy?(payload['authorized'])
      end

      def truthy?(value)
        v = value.is_a?(String) ? value.strip.downcase : value
        [true, 1, '1', 'true', 'yes', 'on', 'evet'].include?(v)
      end

      def audit(type, value, result)
        return unless defined?(NetworkAnalyzer::AuthzScope)
        NetworkAnalyzer::AuthzScope.audit_action(
          action: "osinthunter_#{type}",
          target: value,
          result: {
            status: result[:status],
            simulated: false,
            observations: Array(result[:observations]).length
          }
        )
      rescue
        nil
      end

      def store(id, result)
        RESULTS_MUTEX.synchronize do
          RESULTS[id.to_s] = result
          RESULTS.shift while RESULTS.length > 200
        end
      end

      # ------------------------------------------------------------- helpers
      def envelope(type, value, status, extra = {})
        {
          id: nil, module: type, input: value, status: status,
          simulated: false, generated_at: Time.now.utc.iso8601, elapsed_ms: 0
        }.merge(extra)
      end

      # İlk bulunan boş olmayan ortam anahtarını döndürür (eski/yeni ad uyumu).
      def api_key(*names)
        names.each do |name|
          value = ENV[name.to_s].to_s.strip
          return value unless value.empty?
        end
        nil
      end

      def safe_text(value, max = 300)
        raw = value.to_s
        s = if raw.encoding == Encoding::UTF_8
              raw
            else
              raw.dup.force_encoding(Encoding::UTF_8)
            end
        s = s.scrub('?') unless s.valid_encoding?
        s.gsub(/[\x00-\x08\x0B\x0C\x0E-\x1F]/, '?')[0, max].to_s
      rescue
        value.to_s[0, max].to_s
      end

      def now_iso
        Time.now.utc.iso8601
      end

      # ---------------------------------------------------------------- http
      def http_get(url, timeout: 6, headers: {}, max_redirects: 3)
        t0 = Time.now
        uri = URI(url.to_s)
        redirects = 0
        loop do
          return { ok: false, error: 'unsupported_scheme', url: uri.to_s } unless %w[http https].include?(uri.scheme)
          if literal_ip?(uri.host) && private_ip?(uri.host)
            return { ok: false, error: 'private_address_blocked', url: uri.to_s }
          end

          http = Net::HTTP.new(uri.host, uri.port)
          http.use_ssl = uri.scheme == 'https'
          http.open_timeout = [timeout, 8].min
          http.read_timeout = timeout
          http.ssl_timeout = timeout if http.respond_to?(:ssl_timeout=)

          req = Net::HTTP::Get.new(uri.request_uri)
          req['User-Agent'] = headers['User-Agent'] || DEFAULT_UA
          req['Accept'] = headers['Accept'] || 'text/html,application/json;q=0.9,*/*;q=0.8'
          headers.each do |k, v|
            next if k.to_s.casecmp?('user-agent') || k.to_s.casecmp?('accept')
            req[k] = v.to_s
          end

          res = http.request(req)
          if res.is_a?(Net::HTTPRedirection) && res['location'] && redirects < max_redirects
            uri = URI.join(uri.to_s, res['location'].to_s)
            redirects += 1
            next
          end

          body = res.body.to_s
          body = body[0, MAX_BODY] if body.bytesize > MAX_BODY
          return {
            ok: true, url: uri.to_s, status: res.code.to_i,
            headers: res.to_hash, body: body,
            elapsed_ms: ((Time.now - t0) * 1000).round(1)
          }
        end
      rescue => e
        { ok: false, error: "#{e.class}: #{safe_text(e.message, 160)}", url: url.to_s,
          elapsed_ms: ((Time.now - t0) * 1000).round(1) }
      end

      def json_get(url, timeout: 8, headers: {})
        r = http_get(url, timeout: timeout, headers: headers.merge('Accept' => 'application/json'))
        return r.merge(json: nil) unless r[:ok]
        parsed = begin
          JSON.parse(r[:body].to_s)
        rescue
          nil
        end
        r.merge(json: parsed)
      end

      # JSON gövdeli POST; dış API'ler (arama, abuse vb.) için.
      def http_post(url, body:, headers: {}, timeout: 8)
        t0 = Time.now
        uri = URI(url.to_s)
        return { ok: false, error: 'unsupported_scheme', url: uri.to_s } unless %w[http https].include?(uri.scheme.to_s)
        if literal_ip?(uri.host) && private_ip?(uri.host)
          return { ok: false, error: 'private_address_blocked', url: uri.to_s }
        end

        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = uri.scheme == 'https'
        http.open_timeout = [timeout, 8].min
        http.read_timeout = timeout
        http.ssl_timeout = timeout if http.respond_to?(:ssl_timeout=)

        req = Net::HTTP::Post.new(uri.request_uri)
        req['User-Agent'] = headers['User-Agent'] || DEFAULT_UA
        req['Content-Type'] = 'application/json'
        headers.each { |k, v| req[k] = v.to_s }
        req.body = body.is_a?(String) ? body : JSON.generate(body)

        res = http.request(req)
        raw = res.body.to_s
        parsed = begin
          JSON.parse(raw)
        rescue
          nil
        end
        {
          ok: true, url: uri.to_s, status: res.code.to_i,
          headers: res.to_hash, body: raw[0, MAX_BODY], json: parsed,
          elapsed_ms: ((Time.now - t0) * 1000).round(1)
        }
      rescue StandardError => e
        { ok: false, error: "#{e.class}: #{safe_text(e.message, 160)}", url: url.to_s,
          elapsed_ms: ((Time.now - (t0 || Time.now)) * 1000).round(1) }
      end

      def http_headers_of(response)
        (response[:headers] || {}).each_with_object({}) do |(key, values), out|
          out[key.to_s.downcase] = Array(values).join(', ')
        end
      end

      # ----------------------------------------------------------------- dns
      def dns_records(name, type, timeout: 4)
        Timeout.timeout(timeout) do
          Resolv::DNS.open do |dns|
            records = dns.getresources(name.to_s, Resolv::DNS::Resource::IN.const_get(type))
            records.map { |r| format_dns_record(type, r) }.compact
          end
        end
      rescue
        []
      end

      def format_dns_record(type, record)
        case type.to_s
        when 'A', 'AAAA'
          record.respond_to?(:address) ? record.address.to_s : nil
        when 'MX'
          exchange = record.exchange.to_s
          "#{record.preference} #{exchange.empty? ? '.' : exchange}"
        when 'SOA'
          "mname=#{record.mname} rname=#{record.rname} serial=#{record.serial} " \
            "refresh=#{record.refresh} retry=#{record.retry} expire=#{record.expire} minimum=#{record.minimum}"
        when 'NS', 'CNAME', 'PTR'
          record.respond_to?(:name) ? record.name.to_s : nil
        when 'TXT'
          if record.respond_to?(:strings)
            record.strings.map { |s| safe_text(s, 500) }.join(' ')
          else
            safe_text(record.to_s, 500)
          end
        else
          safe_text(record.to_s, 500)
        end
      rescue
        nil
      end

      # ------------------------------------------------------------- parallel
      # Küçük, sabit boyutlu iş parçacığı havuzu. Ağ çağrıları birbirini
      # beklemesin; toplam süre deadline ile sınırlanır.
      def concurrent_map(items, concurrency: 8, timeout: 25)
        items = Array(items)
        return [] if items.empty?

        results = Array.new(items.length)
        queue = Queue.new
        items.each_with_index { |item, i| queue << [item, i] }

        workers = [concurrency, items.length].min.times.map do
          Thread.new do
            loop do
              item, idx = begin
                queue.pop(true)
              rescue ThreadError
                break
              end
              results[idx] = begin
                yield(item)
              rescue => e
                { error: "#{e.class}: #{safe_text(e.message, 120)}" }
              end
            end
          end
        end

        deadline = Time.now + timeout
        workers.each { |t| t.join([deadline - Time.now, 0].max) }
        workers.each { |t| t.kill if t.alive? }
        results.compact
      end

      # ---------------------------------------------------------------- dns
      # Tek DNS oturumunda birden çok kayıt tipi; toplam süre sınırlı.
      def dns_bundle(name, types = %w[A AAAA MX NS TXT CNAME], timeout: 6)
        out = types.each_with_object({}) { |t, h| h[t] = [] }
        Timeout.timeout(timeout) do
          Resolv::DNS.open do |dns|
            types.each do |type|
              begin
                klass = Resolv::DNS::Resource::IN.const_get(type)
                dns.getresources(name.to_s, klass).each do |r|
                  v = format_dns_record(type, r)
                  out[type] << v if v
                end
              rescue StandardError
                next
              end
            end
          end
        end
        out
      rescue StandardError
        out || {}
      end

      # ---------------------------------------------------------------- tls
      def tls_info(host, port: 443, timeout: 5)
        require 'openssl'
        require 'socket'
        ctx = OpenSSL::SSL::SSLContext.new
        ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
        tcp = Socket.tcp(host.to_s, port, connect_timeout: timeout)
        ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
        ssl.hostname = host.to_s if ssl.respond_to?(:hostname=)
        ssl.sync_close = true
        ssl.connect
        cert = ssl.peer_cert
        return { ok: false, error: 'no_certificate' } unless cert
        {
          ok: true,
          subject: cert.subject.to_s,
          issuer: cert.issuer.to_s,
          serial: cert.serial.to_s,
          not_before: cert.not_before.utc.iso8601,
          not_after: cert.not_after.utc.iso8601,
          days_left: ((cert.not_after - Time.now) / 86_400.0).round(1),
          san: Array(cert.extensions.find { |e| e.oid == 'subjectAltName' }&.value.to_s.split(/,\s*/)),
          protocol: ssl.ssl_version
        }
      rescue StandardError => e
        { ok: false, error: "#{e.class}: #{safe_text(e.message, 160)}" }
      ensure
        begin; ssl&.close; rescue StandardError; end
        begin; tcp&.close; rescue StandardError; end
      end

      # -------------------------------------------------------------- public
      PRIVATE_RANGES = %w[
        0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16
        172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 198.18.0.0/15
        198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4
        ::/128 ::1/128 fc00::/7 fe80::/10 ff00::/8 2001:db8::/32
      ].map { |c| IPAddr.new(c) }.freeze

      def private_ip?(ip)
        addr = IPAddr.new(ip.to_s)
        PRIVATE_RANGES.any? { |r| r.include?(addr) }
      rescue StandardError
        true
      end

      def literal_ip?(host)
        IPAddr.new(host.to_s)
        true
      rescue StandardError
        false
      end

      def public_host?(host)
        addresses = dns_records(host, 'A', timeout: 3)
        return false if addresses.empty?
        addresses.none? { |ip| private_ip?(ip) }
      rescue StandardError
        false
      end

      # ----------------------------------------------------------------- sites
      def sites
        return @sites if defined?(@sites) && @sites
        raw = File.file?(SITES_FILE) ? File.read(SITES_FILE) : '[]'
        parsed = JSON.parse(raw) rescue []
        @sites = Array(parsed).select { |s| s.is_a?(Hash) && s['name'] && s['url'] }
      end

      def reset_sites!
        @sites = nil
      end
    end
  end
end

require_relative 'osint_hunter/username'
require_relative 'osint_hunter/social'
require_relative 'osint_hunter/domain'
require_relative 'osint_hunter/ip'
require_relative 'osint_hunter/email'
require_relative 'osint_hunter/websearch'
