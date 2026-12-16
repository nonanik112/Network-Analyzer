# lib/network_analyzer/osint_hunter/domain.rb
#
# Alan adı OSINT'i — tamamı gerçek DNS/RDAP/HTTP yanıtlarından:
#   DNS (A/AAAA/MX/NS/TXT/CNAME/SOA), RDAP kayıt bilgisi, crt.sh sertifika
#   şeffaflığı, HTTPS sertifikası, e-posta kimlik doğrulama (SPF/DMARC/DKIM)
#   ve ana sayfa güvenlik başlıkları.
# Erişilemeyen kaynak "unavailable" olarak işaretlenir, uydurulmaz.

require 'cgi'

module NetworkAnalyzer
  module OsintHunter
    module Domain
      module_function

      DOMAIN_RE = /\A(?=.{1,253}\z)(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\z/i
      DKIM_SELECTORS = %w[default google selector1 selector2 k1 mail dkim].freeze

      def run(domain, opts = {})
        value = domain.to_s.strip.downcase.sub(/\.\z/, '')
        return { status: 'error', error: 'invalid_domain' } unless value.match?(DOMAIN_RE)

        dns = OsintHunter.dns_bundle(value, %w[A AAAA MX NS TXT CNAME SOA])
        addresses = Array(dns['A']) + Array(dns['AAAA'])
        public_http = addresses.any? && addresses.none? { |ip| OsintHunter.private_ip?(ip) }

        sources = { dns: { status: dns.values.any? { |v| v.any? } ? 'ok' : 'empty', records: dns } }

        # Bağımsız kaynaklar paralel; toplam süre en yavaş kaynağa bağlı.
        tasks = %i[rdap certificate_transparency tls homepage mail_authentication]
        lookups = OsintHunter.concurrent_map(tasks, concurrency: 5, timeout: 24) do |key|
          result_value =
            begin
              case key
              when :rdap
                rdap(value)
              when :certificate_transparency
                certificate_transparency(value, opts)
              when :tls
                addresses.empty? ? { status: 'skipped', reason: 'no_address' } :
                                   OsintHunter.tls_info(value).merge(status: 'ok')
              when :homepage
                public_http ? homepage(value) : { status: 'skipped', reason: 'non_public_or_unresolved' }
              when :mail_authentication
                mail_posture(value, dns)
              end
            rescue StandardError => e
              { status: 'error', reason: OsintHunter.safe_text(e.message, 160) }
            end
          [key, result_value]
        end
        lookups.each do |pair|
          sources[pair[0]] = pair[1] if pair.is_a?(Array) && pair.length == 2
        end

        mail = sources[:mail_authentication] || { status: 'skipped' }

        observations = []
        observations << "A: #{Array(dns['A']).join(', ')}" if Array(dns['A']).any?
        observations << "MX: #{Array(dns['MX']).join(', ')}" if Array(dns['MX']).any?
        observations << "NS: #{Array(dns['NS']).join(', ')}" if Array(dns['NS']).any?
        if mail[:status].to_s == 'ok'
          observations << (mail[:spf] ? "SPF: #{mail[:spf]}" : 'SPF kaydı yok')
          observations << (mail[:dmarc] ? "DMARC: #{mail[:dmarc]}" : 'DMARC kaydı yok')
          observations << "DKIM: #{Array(mail[:dkim]).map { |d| d[:selector] }.join(', ')}" if Array(mail[:dkim]).any?
        else
          observations << "E-posta kimlik doğrulama durumu: #{mail[:status] || 'unavailable'}" \
                          "#{mail[:reason] ? " (#{mail[:reason]})" : ''}"
        end
        observations << 'HTTPS sertifikası alınamadı' if sources[:tls].is_a?(Hash) && sources[:tls][:ok] == false

        {
          status: 'ok',
          domain: value,
          addresses: addresses,
          sources: sources,
          observations: observations,
          certificate_transparency_count: (sources[:certificate_transparency].is_a?(Hash) ? sources[:certificate_transparency][:count].to_i : 0)
        }
      end

      # ---------------------------------------------------------------- RDAP
      def rdap(domain)
        res = OsintHunter.json_get("https://rdap.org/domain/#{CGI.escape(domain)}", timeout: 10)
        unless res[:ok]
          return { status: 'unavailable', source: 'rdap.org', reason: res[:error] }
        end
        if res[:status].to_i != 200 || !res[:json].is_a?(Hash)
          return { status: 'not_found', source: 'rdap.org', http_status: res[:status].to_i }
        end

        j = res[:json]
        events = Array(j['events']).each_with_object({}) do |e, h|
          next unless e.is_a?(Hash)
          h[e['eventAction'].to_s] = e['eventDate'].to_s
        end

        registrar = nil
        Array(j['entities']).each do |ent|
          next unless ent.is_a?(Hash)
          roles = Array(ent['roles']).map(&:to_s)
          next unless roles.include?('registrar')
          registrar = vcard_name(ent['vcardArray']) || ent['handle'].to_s
          break
        end

        {
          status: 'ok', source: 'rdap.org',
          handle: j['handle'], ldh_name: j['ldhName'],
          registrar: registrar,
          statuses: Array(j['status']),
          nameservers: Array(j['nameservers']).map { |n| n.is_a?(Hash) ? (n['ldhName'] || n['unicodeName']) : nil }.compact,
          events: events,
          secure_dns: j['secureDNS'].is_a?(Hash) ? j['secureDNS'] : nil
        }
      rescue StandardError => e
        { status: 'error', source: 'rdap.org', reason: OsintHunter.safe_text(e.message, 160) }
      end

      def vcard_name(vcard)
        return nil unless vcard.is_a?(Array) && vcard[1].is_a?(Array)
        fn = vcard[1].find { |row| row.is_a?(Array) && row[0].to_s == 'fn' }
        fn && fn[3].to_s
      rescue
        nil
      end

      # ------------------------------------------------------- cert transparency
      # Üç bağımsız kaynak paralel denenir; biri çalışırsa sonuç gerçektir.
      # crt.sh tek başına sık sık 502 verdiği için yedekler zorunlu.
      def certificate_transparency(domain, opts = {})
        limit = opts['subdomain_limit'].to_i
        limit = 300 if limit <= 0
        limit = [limit, 1000].min

        providers = %i[certspotter crt_sh hackertarget]
        results = OsintHunter.concurrent_map(providers, concurrency: 3, timeout: 22) do |provider|
          [provider, ct_provider(provider, domain)]
        end

        names = []
        source_status = {}
        results.each do |provider, r|
          source_status[provider] = r.reject { |k, _| k == :names }
          names.concat(Array(r[:names]))
        end

        names = names.map { |n| n.to_s.strip.downcase.sub(/\A\*\./, '') }
                     .select { |n| n.match?(/\A[a-z0-9.\-]+\z/) }
                     .select { |n| n == domain || n.end_with?(".#{domain}") }
                     .uniq
                     .sort
                     .first(limit)

        if names.empty? && source_status.values.all? { |s| s[:status] != 'ok' }
          return { status: 'unavailable', sources: source_status,
                   reason: 'all_ct_sources_failed' }
        end

        { status: 'ok', sources: source_status, count: names.length,
          subdomains: names, truncated: names.length >= limit }
      rescue StandardError => e
        { status: 'error', reason: OsintHunter.safe_text(e.message, 160) }
      end

      def ct_provider(provider, domain)
        case provider
        when :certspotter then ct_certspotter(domain)
        when :crt_sh     then ct_crt_sh(domain)
        when :hackertarget then ct_hackertarget(domain)
        else { status: 'error', reason: 'unknown_provider' }
        end
      end

      def ct_certspotter(domain)
        res = OsintHunter.http_get(
          "https://api.certspotter.com/v1/issuances?domain=#{CGI.escape(domain)}" \
          '&include_subdomains=true&expand=dns_names',
          timeout: 12,
          headers: { 'Accept' => 'application/json' }
        )
        return { status: 'unavailable', reason: res[:error] } unless res[:ok]
        return { status: 'unavailable', reason: "http_#{res[:status].to_i}" } unless res[:status].to_i == 200

        rows = begin
          JSON.parse(res[:body].to_s)
        rescue
          nil
        end
        return { status: 'unavailable', reason: 'invalid_json' } unless rows.is_a?(Array)

        names = rows.flat_map do |row|
          next [] unless row.is_a?(Hash)
          Array(row['dns_names']) + [row['common_name']].compact
        end
        { status: 'ok', names: names }
      rescue StandardError => e
        { status: 'error', reason: OsintHunter.safe_text(e.message, 160) }
      end

      def ct_crt_sh(domain)
        res = OsintHunter.http_get(
          "https://crt.sh/?q=#{CGI.escape(domain)}&output=json",
          timeout: 14,
          headers: { 'Accept' => 'application/json' }
        )
        return { status: 'unavailable', reason: res[:error] } unless res[:ok]
        unless res[:status].to_i == 200
          return { status: 'unavailable', reason: "http_#{res[:status].to_i}" }
        end
        rows = begin
          JSON.parse(res[:body].to_s)
        rescue
          nil
        end
        return { status: 'unavailable', reason: 'invalid_json' } unless rows.is_a?(Array)

        names = rows.flat_map do |row|
          next [] unless row.is_a?(Hash)
          row['name_value'].to_s.split("\n")
        end
        { status: 'ok', names: names }
      rescue StandardError => e
        { status: 'error', reason: OsintHunter.safe_text(e.message, 160) }
      end

      # Ücretsiz, anahtarsız: "host,ip" satırları.
      def ct_hackertarget(domain)
        res = OsintHunter.http_get(
          "https://api.hackertarget.com/hostsearch/?q=#{CGI.escape(domain)}",
          timeout: 10
        )
        return { status: 'unavailable', reason: res[:error] } unless res[:ok]

        body = res[:body].to_s.strip
        if res[:status].to_i != 200 || body.downcase.include?('api count exceeded') ||
           body.downcase.start_with?('error')
          return { status: 'unavailable', reason: body[0, 80] }
        end

        names = body.lines.map { |line| line.split(',').first.to_s.strip }.reject(&:empty?)
        { status: 'ok', names: names }
      rescue StandardError => e
        { status: 'error', reason: OsintHunter.safe_text(e.message, 160) }
      end


      # ------------------------------------------------------------ homepage
      def homepage(domain)
        attempts = ["https://#{domain}/", "http://#{domain}/"]
        last = nil
        attempts.each do |url|
          res = OsintHunter.http_get(url, timeout: 8)
          last = res
          next unless res[:ok]
          headers = OsintHunter.http_headers_of(res)
          body = res[:body].to_s
          return {
            status: 'ok', url: res[:url] || url, http_status: res[:status].to_i,
            title: extract_title(body),
            server: headers['server'],
            powered_by: headers['x-powered-by'],
            security_headers: security_headers(headers),
            redirects_to: (res[:url] != url ? res[:url] : nil)
          }
        end
        { status: 'unavailable', reason: last && last[:error] }
      rescue StandardError => e
        { status: 'error', reason: OsintHunter.safe_text(e.message, 160) }
      end

      def security_headers(headers)
        %w[
          strict-transport-security content-security-policy x-frame-options
          x-content-type-options referrer-policy permissions-policy
          cross-origin-opener-policy cross-origin-resource-policy
        ].each_with_object({}) do |h, out|
          out[h] = headers[h] if headers[h]
        end
      end

      def extract_title(html)
        m = html.to_s.match(%r{<title[^>]*>(.*?)</title>}im)
        m && OsintHunter.safe_text(m[1].to_s.gsub(/\s+/, ' ').strip, 160)
      rescue
        nil
      end

      # -------------------------------------------------------- mail posture
      def mail_posture(domain, dns)
        txt = Array(dns['TXT'])
        spf = txt.find { |t| t.to_s.downcase.start_with?('v=spf1') }

        dmarc_txt = OsintHunter.dns_records("_dmarc.#{domain}", 'TXT', timeout: 4)
        dmarc = dmarc_txt.find { |t| t.to_s.downcase.include?('v=dmarc1') }

        dkim = OsintHunter.concurrent_map(DKIM_SELECTORS, concurrency: 6, timeout: 8) do |sel|
          recs = OsintHunter.dns_records("#{sel}._domainkey.#{domain}", 'TXT', timeout: 3)
          # Wildcard "v=DKIM1; p=" (boş anahtar) geçerli DKIM değildir.
          found = recs.find { |t| t.to_s.match?(/\bp=[A-Za-z0-9+\/]{16,}/) }
          found ? { selector: sel, record_present: true } : nil
        end.compact

        {
          status: 'ok',
          spf: spf,
          spf_present: !spf.nil?,
          dmarc: dmarc,
          dmarc_present: !dmarc.nil?,
          dkim: dkim,
          dkim_present: dkim.any?
        }
      rescue StandardError => e
        { status: 'error', reason: OsintHunter.safe_text(e.message, 160) }
      end
    end
  end
end
