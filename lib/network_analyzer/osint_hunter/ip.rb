# lib/network_analyzer/osint_hunter/ip.rb
#
# IP adresi OSINT'i — RDAP, ters DNS, BGP/ASN ve coğrafi veri.
# Anahtarsız kaynaklar varsayılan; AbuseIPDB / Shodan / VirusTotal yalnızca
# ortam değişkeninde anahtar varsa sorgulanır. Başarısız kaynak "unavailable".

require 'ipaddr'
require 'resolv'
require 'cgi'

module NetworkAnalyzer
  module OsintHunter
    module IP
      module_function

      def run(ip, opts = {})
        value = ip.to_s.strip
        return { status: 'error', error: 'invalid_ip' } if value.empty? || value.include?('/') || value.include?('%')
        addr = begin
          IPAddr.new(value)
        rescue StandardError
          nil
        end
        return { status: 'error', error: 'invalid_ip' } unless addr
        value = addr.to_s

        allow_private = OsintHunter.truthy?(opts['allow_private'])
        if OsintHunter.private_ip?(value) && !allow_private
          return { status: 'error', error: 'private_or_reserved_target',
                   detail: 'Özel/ayrılmış adresler varsayılan olarak sorgulanmaz (allow_private=true ile açılır).' }
        end

        sources = {}
        sources[:rdap] = rdap(value)
        sources[:reverse_dns] = reverse_dns(value)
        sources[:bgp] = bgp(value)
        sources[:geo] = geo(value)
        sources[:abuseipdb] = abuseipdb(value) if key?('ABUSEIPDB_API_KEY')
        sources[:shodan] = shodan(value) if key?('SHODAN_API_KEY')
        sources[:virustotal] = virustotal(value) if key?('VIRUSTOTAL_API_KEY')

        observations = []
        ptr = sources[:reverse_dns][:ptr]
        observations << "PTR: #{ptr}" if ptr
        asn = sources[:bgp][:asn]
        observations << "ASN: AS#{asn[:asn]} #{asn[:name]}".strip if asn.is_a?(Hash)
        geo_h = sources[:geo]
        if geo_h[:status] == 'ok'
          loc = [geo_h[:city], geo_h[:region], geo_h[:country]].compact.join(', ')
          observations << "Konum: #{loc}" unless loc.empty?
          observations << "ISP: #{geo_h[:isp]}" if geo_h[:isp]
        end
        if sources[:abuseipdb].is_a?(Hash) && sources[:abuseipdb][:score]
          observations << "AbuseIPDB skoru: #{sources[:abuseipdb][:score]}"
        end

        {
          status: 'ok',
          ip: value,
          version: addr.ipv4? ? 4 : 6,
          private: OsintHunter.private_ip?(value),
          sources: sources,
          observations: observations
        }
      end

      def key?(name)
        !ENV[name].to_s.strip.empty?
      end

      # ---------------------------------------------------------------- RDAP
      def rdap(ip)
        res = OsintHunter.json_get("https://rdap.org/ip/#{ip}", timeout: 10)
        return { status: 'unavailable', source: 'rdap.org', reason: res[:error] } unless res[:ok]
        unless res[:status].to_i == 200 && res[:json].is_a?(Hash)
          return { status: 'not_found', source: 'rdap.org', http_status: res[:status].to_i }
        end
        j = res[:json]
        {
          status: 'ok', source: 'rdap.org',
          handle: j['handle'], name: j['name'], country: j['country'],
          type: j['type'],
          start_address: j['startAddress'], end_address: j['endAddress'],
          statuses: Array(j['status']),
          events: Array(j['events']).each_with_object({}) do |e, h|
            next unless e.is_a?(Hash)
            h[e['eventAction'].to_s] = e['eventDate'].to_s
          end
        }
      rescue StandardError => e
        { status: 'error', source: 'rdap.org', reason: OsintHunter.safe_text(e.message, 160) }
      end

      # ---------------------------------------------------------- reverse DNS
      def reverse_dns(ip)
        ptr = Timeout.timeout(4) { Resolv.getname(ip) }
        { status: 'ok', ptr: ptr.to_s }
      rescue StandardError => e
        { status: 'unavailable', reason: e.class.to_s }
      end

      # ------------------------------------------------------------- BGP/ASN
      # RIPE Stat (anahtar yok) + ipinfo (anahtar yok) paralel.
      def bgp(ip)
        parts = OsintHunter.concurrent_map(%i[ripe ipinfo], concurrency: 2, timeout: 12) do |src|
          [src, (src == :ripe ? bgp_ripe(ip) : bgp_ipinfo(ip))]
        end

        data = {}
        parts.each { |pair| data[pair[0]] = pair[1] if pair.is_a?(Array) && pair.length == 2 }
        ripe = data[:ripe] || {}
        info = data[:ipinfo] || {}

        asn = ripe[:asn] || info[:asn]
        prefixes = Array(ripe[:prefixes]) + Array(info[:prefixes])
        prefixes = prefixes.uniq.first(20)

        if asn.nil? && prefixes.empty?
          return { status: 'unavailable', source: 'ripe_stat+ipinfo',
                   reason: ripe[:reason] || info[:reason] || 'no_asn_data' }
        end

        {
          status: 'ok', source: 'ripe_stat+ipinfo',
          prefixes: prefixes, asn: asn,
          organization: info[:org],
          anycast: info[:anycast]
        }
      rescue StandardError => e
        { status: 'error', source: 'ripe_stat+ipinfo', reason: OsintHunter.safe_text(e.message, 160) }
      end

      def bgp_ripe(ip)
        res = OsintHunter.json_get(
          "https://stat.ripe.net/data/prefix-overview/data.json?resource=#{CGI.escape(ip)}",
          timeout: 10
        )
        return { status: 'unavailable', reason: res[:error] } unless res[:ok]
        j = res[:json]
        unless j.is_a?(Hash) && j.dig('data').is_a?(Hash)
          return { status: 'unavailable', reason: "http_#{res[:status].to_i}" }
        end

        d = j['data']
        first = Array(d['asns']).find { |a| a.is_a?(Hash) }
        asn = first ? {
          asn: first['asn'], name: first['holder'].to_s.split(' - ').first,
          description: first['holder']
        } : nil
        { status: 'ok', asn: asn, prefixes: [d['resource']].compact }
      rescue StandardError => e
        { status: 'error', reason: OsintHunter.safe_text(e.message, 160) }
      end

      def bgp_ipinfo(ip)
        res = OsintHunter.json_get("https://ipinfo.io/#{CGI.escape(ip)}/json", timeout: 8)
        return { status: 'unavailable', reason: res[:error] } unless res[:ok]
        j = res[:json]
        return { status: 'unavailable', reason: "http_#{res[:status].to_i}" } unless j.is_a?(Hash)

        org = j['org'].to_s
        m = org.match(/\AAS(\d+)\s+(.*)\z/)
        asn = m ? { asn: m[1].to_i, name: m[2], description: org } : nil
        {
          status: 'ok', asn: asn, org: (org.empty? ? nil : org),
          prefixes: [], anycast: j['anycast']
        }
      rescue StandardError => e
        { status: 'error', reason: OsintHunter.safe_text(e.message, 160) }
      end

      # ----------------------------------------------------------------- geo
      def geo(ip)
        fields = 'status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,mobile,proxy,hosting,query'
        res = OsintHunter.json_get("http://ip-api.com/json/#{ip}?fields=#{fields}", timeout: 8)
        return { status: 'unavailable', source: 'ip-api.com', reason: res[:error] } unless res[:ok]
        j = res[:json]
        unless j.is_a?(Hash) && j['status'].to_s == 'success'
          return { status: 'unavailable', source: 'ip-api.com',
                   reason: (j.is_a?(Hash) ? j['message'].to_s : "http_#{res[:status].to_i}") }
        end
        {
          status: 'ok', source: 'ip-api.com',
          country: j['country'], country_code: j['countryCode'],
          region: j['regionName'], city: j['city'], zip: j['zip'],
          lat: j['lat'], lon: j['lon'], timezone: j['timezone'],
          isp: j['isp'], org: j['org'], as: j['as'], asname: j['asname'],
          mobile: j['mobile'], proxy: j['proxy'], hosting: j['hosting']
        }
      rescue StandardError => e
        { status: 'error', source: 'ip-api.com', reason: OsintHunter.safe_text(e.message, 160) }
      end

      # ----------------------------------------------------------- keyed APIs
      def abuseipdb(ip)
        res = OsintHunter.json_get(
          "https://api.abuseipdb.com/api/v2/check?ipAddress=#{ip}&maxAgeInDays=90",
          timeout: 10,
          headers: { 'Key' => ENV['ABUSEIPDB_API_KEY'].to_s, 'Accept' => 'application/json' }
        )
        return { status: 'unavailable', source: 'abuseipdb', reason: res[:error] } unless res[:ok]
        j = res[:json]
        d = j.is_a?(Hash) ? j['data'] : nil
        return { status: 'unavailable', source: 'abuseipdb', reason: "http_#{res[:status].to_i}" } unless d.is_a?(Hash)
        {
          status: 'ok', source: 'abuseipdb',
          score: d['abuseConfidenceScore'], total_reports: d['totalReports'],
          last_reported: d['lastReportedAt'], usage_type: d['usageType'],
          domain: d['domain'], is_public: d['isPublic']
        }
      rescue StandardError => e
        { status: 'error', source: 'abuseipdb', reason: OsintHunter.safe_text(e.message, 160) }
      end

      def shodan(ip)
        res = OsintHunter.json_get(
          "https://api.shodan.io/shodan/host/#{ip}?key=#{CGI.escape(ENV['SHODAN_API_KEY'].to_s)}",
          timeout: 12
        )
        return { status: 'unavailable', source: 'shodan', reason: res[:error] } unless res[:ok]
        j = res[:json]
        unless j.is_a?(Hash) && j['ports']
          return { status: 'unavailable', source: 'shodan',
                   reason: (j.is_a?(Hash) ? j['error'].to_s : "http_#{res[:status].to_i}") }
        end
        {
          status: 'ok', source: 'shodan',
          ports: Array(j['ports']).first(100),
          hostnames: Array(j['hostnames']).first(20),
          org: j['org'], isp: j['isp'], os: j['os'],
          country: j['country_name'], city: j['city'],
          vulns: Array(j['vulns']).first(50)
        }
      rescue StandardError => e
        { status: 'error', source: 'shodan', reason: OsintHunter.safe_text(e.message, 160) }
      end

      def virustotal(ip)
        res = OsintHunter.json_get(
          "https://www.virustotal.com/api/v3/ip_addresses/#{ip}",
          timeout: 10,
          headers: { 'x-apikey' => ENV['VIRUSTOTAL_API_KEY'].to_s }
        )
        return { status: 'unavailable', source: 'virustotal', reason: res[:error] } unless res[:ok]
        j = res[:json]
        attrs = j.is_a?(Hash) ? j.dig('data', 'attributes') : nil
        return { status: 'unavailable', source: 'virustotal', reason: "http_#{res[:status].to_i}" } unless attrs.is_a?(Hash)
        stats = attrs['last_analysis_stats'].is_a?(Hash) ? attrs['last_analysis_stats'] : {}
        {
          status: 'ok', source: 'virustotal',
          malicious: stats['malicious'], suspicious: stats['suspicious'],
          harmless: stats['harmless'], undetected: stats['undetected'],
          reputation: attrs['reputation'], as_owner: attrs['as_owner'],
          country: attrs['country']
        }
      rescue StandardError => e
        { status: 'error', source: 'virustotal', reason: OsintHunter.safe_text(e.message, 160) }
      end
    end
  end
end
